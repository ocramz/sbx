//! What the kernel and the container must provide for a policy. `sbx probe`
//! prints every check; `sbx run` performs the same checks before starting
//! anything and refuses to run if one fails. Nothing is skipped or downgraded.
//!
//! The functional checks fork short-lived children; they run while sbx is
//! still single-threaded. A check that needs threads forks a child that
//! starts them, so sbx itself never does.

use crate::egress::Egress;
use crate::landlock_layer::{self, abi_kernel, Probe};
use crate::log::{self, errno, os_err};
use crate::memory;
use crate::notify::{self, Dispatcher, Listener, Received, Stats};
use crate::policy::{
    BindTcp, LandlockAbi, MeasureCfg, NetMode, Notify, Policy, ResolvConfMode, SocketFamily, Violation, RESOLV_CONF,
};
use crate::procfs;
use crate::seccomp_layer::{self, OnMatch, Programs, Reason, Rule, RuleTable, AUDIT_ARCH};
use crate::supervisor;
use seccompiler::sock_filter;
use std::ffi::{CString, OsStr};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub struct Check {
    pub name: &'static str,
    pub outcome: Result<String, String>,
}

const CAP_SYS_PTRACE: u32 = 19;

/// Every requirement of the policy, in order.
pub fn check(p: &Policy) -> Vec<Check> {
    let mut v = vec![
        Check {
            name: "kernel",
            outcome: kernel(),
        },
        Check {
            name: "landlock",
            outcome: landlock(p),
        },
        match p.seccomp.notify {
            Notify::Listener => Check {
                name: "seccomp user notification",
                outcome: seccomp_roundtrip(),
            },
            Notify::Off => Check {
                name: "seccomp filter",
                outcome: seccomp_verdict(p.seccomp.on_violation),
            },
        },
        Check {
            name: "close_range",
            outcome: close_range(),
        },
        Check {
            name: "identity",
            outcome: identity(p),
        },
        Check {
            name: "one sandbox per container",
            outcome: supervisor::claim_sandbox_slot().map(|_| "no other sbx sandbox is running here".into()),
        },
    ];
    if p.landlock.abi == LandlockAbi::Off {
        v.push(Check {
            name: "sandbox uid unused",
            outcome: uid_unused(p.process.uid),
        });
    }
    // SAFETY: getpid has no preconditions.
    if unsafe { libc::getpid() } != 1 {
        v.push(Check {
            name: "child subreaper",
            outcome: subreaper(),
        });
    }
    let egress = p.network.mode == NetMode::Egress;
    let sampling = p.measure != MeasureCfg::Off;
    let ptrace_for: Vec<&str> = [
        egress.then_some(
            "network.mode = \"egress\" (to read connect() arguments and the socket from the sandboxed process)",
        ),
        sampling.then_some("[measure] memory sampling (to read the sandbox's descriptors in /proc/<pid>/fd)"),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !ptrace_for.is_empty() {
        v.push(Check {
            name: "CAP_SYS_PTRACE",
            outcome: cap_sys_ptrace(&ptrace_for),
        });
    }
    if sampling {
        v.push(Check {
            name: "sandbox /proc access",
            outcome: proc_access(p),
        });
    }
    if egress {
        v.push(Check {
            name: "pidfd_getfd + process_vm_readv",
            outcome: ptrace_access(p),
        });
        if p.landlock.abi == LandlockAbi::Off {
            v.push(Check {
                name: "bind, listen and UNIX connect",
                outcome: local_calls(p),
            });
        }
        if let Some(d) = &p.network.dns {
            v.push(Check {
                name: "DNS proxy listen",
                outcome: crate::dns::bind(d).map(|_| format!("can listen on {} (TCP)", d.listen)),
            });
            v.push(Check {
                name: "resolv.conf",
                outcome: resolv_conf(d),
            });
        }
    }
    v
}

/// The errors of every failed check.
pub fn require(p: &Policy) -> Result<(), Vec<String>> {
    let errs: Vec<String> = check(p)
        .into_iter()
        .filter_map(|c| {
            c.outcome
                .err()
                .map(|e| format!("required capability missing: {}: {e}", c.name))
        })
        .collect();
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs)
    }
}

fn kernel() -> Result<String, String> {
    // SAFETY: zeroed utsname is valid; uname fills it.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } != 0 {
        return Err(os_err("uname"));
    }
    // SAFETY: uname NUL-terminates release.
    let release = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    Ok(format!("Linux {release} ({})", std::env::consts::ARCH))
}

fn landlock(p: &Policy) -> Result<String, String> {
    let LandlockAbi::V(pinned) = p.landlock.abi else {
        return Ok(format!(
            "off (landlock.abi = \"off\"); the kernel's Landlock: {}",
            landlock_layer::probe()
        ));
    };
    match landlock_layer::probe() {
        Probe::Available(v) if v >= pinned => Ok(format!("ABI v{v}; the policy pins v{pinned}")),
        Probe::Available(v) => Err(format!(
            "kernel provides ABI v{v}, the policy pins v{pinned} (Linux {})",
            abi_kernel(pinned)
        )),
        other => Err(other.to_string()),
    }
}

fn close_range() -> Result<String, String> {
    // Closing a range that holds no open fds tests availability without side effects.
    let r = unsafe { libc::syscall(libc::SYS_close_range, u32::MAX - 1, u32::MAX - 1, 0u32) };
    if r != 0 {
        return Err(os_err("close_range (Linux 5.9+)"));
    }
    Ok("available".into())
}

fn identity(p: &Policy) -> Result<String, String> {
    let (uid, gid) = (p.process.uid, p.process.gid);
    // SAFETY: id getters have no preconditions.
    let (euid, ruid, rgid) = unsafe { (libc::geteuid(), libc::getuid(), libc::getgid()) };
    if euid == 0 {
        return Ok(format!("sbx runs as root and will run the program as {uid}:{gid}"));
    }
    if p.landlock.abi == LandlockAbi::Off {
        return Err(format!(
            "landlock.abi = \"off\" needs sbx to start as root: as uid {ruid} the program would share the \
             supervisor's uid and could read or rewrite its memory through /proc/<pid>/mem"
        ));
    }
    if ruid != uid || rgid != gid {
        return Err(format!(
            "sbx runs as {ruid}:{rgid} (not root), so it cannot switch to process.uid:gid {uid}:{gid}; \
             start sbx as root or set the policy ids to {ruid}:{rgid}"
        ));
    }
    let groups = supplementary_groups()?;
    if groups.iter().any(|&g| g != gid) {
        return Err(format!(
            "sbx runs as non-root with supplementary groups {groups:?}, which it cannot drop; \
             start it without them (e.g. setpriv --clear-groups)"
        ));
    }
    Ok(format!("sbx runs as {ruid}:{rgid}; the program shares that identity"))
}

/// Without Landlock only the uid separates the sandbox from other processes:
/// one already running as the sandbox uid could be signalled, or read and
/// written through /proc/<pid>/mem.
fn uid_unused(uid: u32) -> Result<String, String> {
    let dir = std::fs::read_dir("/proc").map_err(|e| format!("read /proc: {e}"))?;
    let mut found = Vec::new();
    for entry in dir {
        let entry = entry.map_err(|e| format!("read /proc: {e}"))?;
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        // A process that exits meanwhile is no concern. Bytes: the process
        // name in it need not be UTF-8.
        let Ok(status) = std::fs::read(format!("/proc/{pid}/status")) else {
            continue;
        };
        // Real, effective, saved and filesystem uid.
        let uses = procfs::status_text(&status, "Uid:")
            .is_some_and(|ids| ids.split_whitespace().any(|id| id.parse() == Ok(uid)));
        if uses {
            let name = procfs::status_field(&status, "Name:").map_or_else(|| "?".into(), log::untrusted_bytes);
            found.push(format!("{name} (pid {pid})"));
        }
    }
    if found.is_empty() {
        return Ok(format!("no process runs as uid {uid}"));
    }
    Err(format!(
        "{} already run as uid {uid}; with landlock.abi = \"off\" the sandbox could signal them or read and \
         write their memory through /proc/<pid>/mem, so give process.uid a uid nothing else uses",
        found.join(", ")
    ))
}

fn supplementary_groups() -> Result<Vec<libc::gid_t>, String> {
    // SAFETY: a zero-sized query returns the count.
    let n = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if n < 0 {
        return Err(os_err("getgroups"));
    }
    let mut g = vec![0; n as usize];
    // SAFETY: g has room for n entries.
    let n = unsafe { libc::getgroups(n, g.as_mut_ptr()) };
    if n < 0 {
        return Err(os_err("getgroups"));
    }
    g.truncate(n as usize);
    Ok(g)
}

fn subreaper() -> Result<String, String> {
    let st = fork_check(|| {
        // SAFETY: prctl in the forked child only.
        if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
            return Err(os_err("prctl(PR_SET_CHILD_SUBREAPER)"));
        }
        Ok(())
    })?;
    if !(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0) {
        return Err(format!("the test child failed (wait status {st:#x})"));
    }
    Ok("available".into())
}

/// Run `f` in a forked child and return its wait status; its error text
/// comes back over a pipe. `f` may also end the child some other way.
fn fork_check(f: impl FnOnce() -> Result<(), String>) -> Result<libc::c_int, String> {
    let (r, w) = pipe()?;
    // SAFETY: sbx is single-threaded here; the child only runs `f` and exits.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(os_err("fork"));
    }
    if pid == 0 {
        drop(r);
        let code = match f() {
            Ok(()) => 0,
            Err(e) => {
                // SAFETY: writing a buffer we own to our pipe.
                unsafe { libc::write(w.as_raw_fd(), e.as_ptr().cast(), e.len()) };
                1
            }
        };
        // SAFETY: terminate the child without running destructors.
        unsafe { libc::_exit(code) };
    }
    drop(w);
    let msg = read_all(r);
    let st = wait_child(pid)?;
    if msg.is_empty() {
        Ok(st)
    } else {
        Err(msg)
    }
}

fn pipe() -> Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: fds has room for two descriptors.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(os_err("pipe2"));
    }
    // SAFETY: both fds are new and owned by us.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn read_all(fd: OwnedFd) -> String {
    use std::io::Read;
    let mut s = String::new();
    let mut f = std::fs::File::from(fd);
    if let Err(e) = f.read_to_string(&mut s) {
        return format!("reading the check's result: {e}");
    }
    s
}

fn wait_child(pid: libc::pid_t) -> Result<libc::c_int, String> {
    let mut st = 0;
    loop {
        // SAFETY: waiting for our own child.
        let r = unsafe { libc::waitpid(pid, &mut st, 0) };
        if r == pid {
            return Ok(st);
        }
        if errno() != libc::EINTR {
            return Err(os_err(format!("waitpid({pid})")));
        }
    }
}

/// A filter that turns getppid() into a notification, to exercise the whole
/// listener path: install with the same flags as the policy filter, pass the
/// listener over SCM_RIGHTS, receive, answer.
fn getppid_filter() -> Vec<sock_filter> {
    let ins = |code, jt, jf, k| sock_filter { code, jt, jf, k };
    vec![
        ins(0x20, 0, 0, 4),
        ins(0x15, 1, 0, AUDIT_ARCH),
        ins(0x06, 0, 0, 0x8000_0000),
        ins(0x20, 0, 0, 0),
        ins(0x15, 0, 1, libc::SYS_getppid as u32),
        ins(0x06, 0, 0, libc::SECCOMP_RET_USER_NOTIF),
        ins(0x06, 0, 0, 0x7fff_0000),
    ]
}

const ROUNDTRIP_VALUE: i64 = 4242;

/// In a forked test child: send the error text to the parent and exit.
fn report_and_exit(sock: RawFd, msg: &str) -> ! {
    // SAFETY: sending a buffer we own on our socket, then terminating the child.
    unsafe {
        libc::send(sock, msg.as_ptr().cast(), msg.len(), 0);
        libc::_exit(1)
    }
}

fn seccomp_roundtrip() -> Result<String, String> {
    notify::notif_sizes()?;
    let prog = getppid_filter();
    let mut sv = [0 as RawFd; 2];
    // SAFETY: sv has room for two descriptors.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return Err(os_err("socketpair"));
    }
    // SAFETY: both fds are new and owned by us.
    let (ours, theirs) = unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };
    // SAFETY: single-threaded; the child makes a few syscalls and exits.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(os_err("fork"));
    }
    if pid == 0 {
        drop(ours);
        let s = theirs.as_raw_fd();
        // SAFETY: prctl/syscall in the child only.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            report_and_exit(s, &os_err("prctl(PR_SET_NO_NEW_PRIVS)"));
        }
        let listener = match seccomp_layer::install_with_listener(&prog) {
            Ok(fd) => fd,
            Err(e) => report_and_exit(
                s,
                &format!(
                    "{e} (needs Linux 5.19+ for WAIT_KILLABLE_RECV, and no other seccomp listener in the chain, \
                     e.g. one installed by the container runtime)"
                ),
            ),
        };
        if let Err(e) = notify::send_fd(s, listener) {
            report_and_exit(s, &e);
        }
        // SAFETY: plain syscall, answered by the parent.
        let v = unsafe { libc::syscall(libc::SYS_getppid) };
        unsafe { libc::_exit(if v == ROUNDTRIP_VALUE { 0 } else { 2 }) };
    }
    drop(theirs);
    let result = (|| {
        let fd = match notify::recv_fd(ours.as_raw_fd())? {
            Received::Fd(fd) => fd,
            Received::Text(t) => return Err(t),
            Received::Eof => return Err("the test child exited before passing its listener".into()),
        };
        let l = Listener::new(fd)?;
        let n = l.recv(5000)?.ok_or("no notification within 5s")?;
        if n.data.nr as i64 != libc::SYS_getppid {
            return Err(format!("unexpected notification for syscall {}", n.data.nr));
        }
        l.respond(n.id, 0, ROUNDTRIP_VALUE)
    })();
    if result.is_err() {
        // SAFETY: killing our own test child.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    let st = wait_child(pid)?;
    result?;
    if !(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0) {
        return Err(format!(
            "the test child saw the wrong syscall result (wait status {st:#x})"
        ));
    }
    Ok("listener with WAIT_KILLABLE_RECV, fd passing and replies work".into())
}

/// seccomp.notify = "off": the prelude and a one-rule policy filter
/// (getppid), compiled and installed as sbx installs the real ones, and the
/// kernel's verdict on a match: EPERM, or the process killed by SIGSYS.
fn seccomp_verdict(v: Violation) -> Result<String, String> {
    let table = RuleTable {
        rules: vec![Rule {
            nr: libc::SYS_getppid,
            conds: vec![],
            reason: Reason::DenyList { source: "sbx probe" },
        }],
    };
    let prog = seccomp_layer::compile(&table, OnMatch::Verdict(v))?;
    let prelude = seccomp_layer::prelude();
    let st = fork_check(|| {
        let no_core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: setrlimit, prctl and syscalls in the forked child only.
        unsafe {
            // A process killed by SIGSYS dumps core by default.
            if libc::setrlimit(libc::RLIMIT_CORE, &no_core) != 0 {
                return Err(os_err("setrlimit(RLIMIT_CORE = 0)"));
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(os_err("prctl(PR_SET_NO_NEW_PRIVS)"));
            }
        }
        seccomp_layer::install_prelude(&prelude)?;
        seccomp_layer::install_without_listener(&prog)?;
        // SAFETY: a plain syscall, which the filter refuses.
        let r = unsafe { libc::syscall(libc::SYS_getppid) };
        match (v, r, errno()) {
            (Violation::Errno, -1, libc::EPERM) => Ok(()),
            (Violation::Errno, _, e) => Err(format!(
                "getppid returned {r} (errno {e}) under a filter that fails it with EPERM"
            )),
            (Violation::Kill, _, _) => Err(format!("getppid returned {r} under a filter that kills the process")),
        }
    })?;
    let what = "prelude and policy filter installed without a listener";
    match v {
        Violation::Errno if libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0 => {
            Ok(format!("{what}; a match fails with EPERM"))
        }
        Violation::Kill if libc::WIFSIGNALED(st) && libc::WTERMSIG(st) == libc::SIGSYS => {
            Ok(format!("{what}; a match kills the process with SIGSYS"))
        }
        _ => Err(format!(
            "the test child ended with wait status {st:#x}, not as on_violation = \"{}\" requires",
            format!("{v:?}").to_lowercase()
        )),
    }
}

fn cap_sys_ptrace(needed_by: &[&str]) -> Result<String, String> {
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| format!("read /proc/self/status: {e}"))?;
    let eff = status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        .ok_or("/proc/self/status has no CapEff line")?;
    if eff & (1 << CAP_SYS_PTRACE) == 0 {
        return Err(format!(
            "{} need{} CAP_SYS_PTRACE in sbx's effective set (docker run --cap-add=SYS_PTRACE; Kubernetes: \
             securityContext.capabilities.add: [SYS_PTRACE])",
            needed_by.join(" and "),
            if needed_by.len() == 1 { "s" } else { "" }
        ));
    }
    Ok("present".into())
}

/// Read what memory sampling reads from a child that runs as the sandbox
/// identity, holds a memfd and has made itself non-dumpable, as a
/// sandboxed program may to hide its descriptors.
fn proc_access(p: &Policy) -> Result<String, String> {
    let (ready_r, ready_w) = pipe()?;
    let (hold_r, hold_w) = pipe()?;
    let (uid, gid) = (p.process.uid, p.process.gid);
    // SAFETY: single-threaded; the child switches identity and blocks.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(os_err("fork"));
    }
    if pid == 0 {
        drop(ready_r);
        drop(hold_w);
        // SAFETY: identity switch, prctl, memfd_create and pipe IO in the child only.
        unsafe {
            if libc::geteuid() == 0
                && (libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setresgid(gid, gid, gid) != 0
                    || libc::setresuid(uid, uid, uid) != 0)
            {
                libc::_exit(3);
            }
            if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                libc::_exit(4);
            }
            if libc::memfd_create(c"sbx-probe".as_ptr(), libc::MFD_CLOEXEC) < 0 {
                libc::_exit(5);
            }
            let b = 1u8;
            libc::write(ready_w.as_raw_fd(), (&b as *const u8).cast(), 1);
            let mut b = 0u8;
            libc::read(hold_r.as_raw_fd(), (&mut b as *mut u8).cast(), 1);
            libc::_exit(0);
        }
    }
    drop(ready_w);
    drop(hold_r);
    let result = (|| {
        let mut b = 0u8;
        // SAFETY: reading one byte into b; EOF means the child failed its setup.
        if unsafe { libc::read(ready_r.as_raw_fd(), (&mut b as *mut u8).cast(), 1) } != 1 {
            return Err(None);
        }
        // Through its /proc directory, as sampling reads every process.
        let (dir, _) = memory::ProcDir::open(pid).map_err(|e| Some(e.to_string()))?;
        dir.mem().map_err(|e| Some(e.to_string()))?;
        let fds = dir.memfds().map_err(|e| {
            Some(format!(
                "{e} (reading the descriptors of a non-dumpable process of another uid needs CAP_SYS_PTRACE)"
            ))
        })?;
        if fds.is_empty() {
            return Err(Some(format!("/proc/{pid}/fd shows no memfd")));
        }
        memory::sysv_segments().map_err(Some)?;
        Ok(())
    })();
    drop(hold_w);
    // SAFETY: killing our own test child (it may be blocked or already gone).
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let st = wait_child(pid)?;
    let setup = |code| {
        let what = match code {
            3 => format!("switch to {uid}:{gid}"),
            4 => "make itself non-dumpable".to_string(),
            5 => "create a memfd".to_string(),
            _ => format!("start (wait status {st:#x})"),
        };
        format!("the test child could not {what}")
    };
    match result {
        Ok(_) => Ok(format!(
            "reads the memory, memfds and SysV segments of a non-dumpable process running as {uid}:{gid}"
        )),
        Err(Some(e)) => Err(e),
        Err(None) => Err(setup(if libc::WIFEXITED(st) { libc::WEXITSTATUS(st) } else { -1 })),
    }
}

static MARKER: [u8; 8] = *b"sbx-mark";

/// Open a pidfd on a child running as the sandbox identity, take one of its
/// fds and read its memory: exactly what the egress filter does.
fn ptrace_access(p: &Policy) -> Result<String, String> {
    let (r, w) = pipe()?;
    let (uid, gid) = (p.process.uid, p.process.gid);
    // SAFETY: single-threaded; the child switches identity and blocks.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(os_err("fork"));
    }
    if pid == 0 {
        drop(w);
        // SAFETY: identity switch and blocking read in the child only.
        unsafe {
            if libc::geteuid() == 0
                && (libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setresgid(gid, gid, gid) != 0
                    || libc::setresuid(uid, uid, uid) != 0)
            {
                libc::_exit(3);
            }
            let mut b = 0u8;
            libc::read(r.as_raw_fd(), (&mut b as *mut u8).cast(), 1);
            libc::_exit(0);
        }
    }
    let theirs = r.as_raw_fd();
    let result = (|| {
        let pidfd = notify::pidfd_open_thread(pid).map_err(|e| {
            format!(
                "pidfd_open(PIDFD_THREAD): {} (needs Linux 6.9+)",
                std::io::Error::from_raw_os_error(e)
            )
        })?;
        crate::egress::pidfd_getfd(&pidfd, theirs).map_err(|e| {
            format!(
                "pidfd_getfd: {} (needs CAP_SYS_PTRACE, Yama ptrace_scope < 3, and a seccomp profile that \
                 allows pidfd_getfd)",
                std::io::Error::from_raw_os_error(e)
            )
        })?;
        let got = crate::egress::read_memory(pid, MARKER.as_ptr() as u64, MARKER.len())
            .map_err(|e| format!("process_vm_readv: {}", std::io::Error::from_raw_os_error(e)))?;
        if got != MARKER {
            return Err("process_vm_readv returned the wrong bytes".into());
        }
        Ok(())
    })();
    drop(w);
    drop(r);
    // SAFETY: killing our own test child (it may be blocked or already gone).
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let st = wait_child(pid)?;
    if libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 3 {
        return Err(format!("the test child could not switch to {uid}:{gid}"));
    }
    result.map(|_| format!("works on a process running as {uid}:{gid}"))
}

fn resolv_conf(d: &crate::policy::DnsCfg) -> Result<String, String> {
    match d.resolv_conf {
        ResolvConfMode::Write => {
            let meta = std::fs::symlink_metadata(RESOLV_CONF).map_err(|e| format!("{RESOLV_CONF}: {e}"))?;
            if !meta.file_type().is_file() {
                return Err(format!(
                    "{RESOLV_CONF} is not a regular file; sbx only writes regular files"
                ));
            }
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(RESOLV_CONF)
                .map_err(|e| format!("{RESOLV_CONF} is not writable: {e}"))?;
            Ok(format!("{RESOLV_CONF} is writable and will point at {}", d.listen))
        }
        ResolvConfMode::Verify => {
            let c = std::fs::read_to_string(RESOLV_CONF).map_err(|e| format!("{RESOLV_CONF}: {e}"))?;
            crate::dns::verify_resolv_conf(d.listen.ip(), &c).map(|_| format!("{RESOLV_CONF} points at {}", d.listen))
        }
    }
}

/// The calls a policy's probe child makes after its filter is installed.
const PROBE_CALLS: [&str; 5] = ["socket", "bind", "listen", "connect", "sendto"];

/// Egress mode without Landlock: sbx carries out bind, listen and UNIX
/// connect (local.rs). A forked probe supervisor runs the policy's egress
/// filter, as `sbx run` would, for a test child that runs as the sandbox
/// under the policy's filter. That filter comes from the policy with
/// `on_violation = "errno"` and none of the probe's calls in `seccomp.deny`,
/// so that the refusals can be seen.
fn local_calls(p: &Policy) -> Result<String, String> {
    let mut probe = p.clone();
    probe.seccomp.on_violation = Violation::Errno;
    probe.seccomp.deny.retain(|n| !PROBE_CALLS.contains(&n.as_str()));
    let programs = seccomp_layer::build(&probe)?;
    if programs.on_match != OnMatch::Notify {
        return Err("egress mode needs seccomp.notify = \"listener\"".into());
    }
    let egress = Arc::new(Egress::new(&probe)?);
    let st = fork_check(move || probe_supervisor(&probe, programs, egress))?;
    if !(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0) {
        return Err(format!("the probe's supervisor ended with wait status {st:#x}"));
    }
    let tcp = match p.network.bind_tcp {
        BindTcp::Loopback => "a loopback listener and a connect to it",
        BindTcp::Ports(_) => "no TCP bind (bind_tcp = [])",
    };
    let unix = if p.seccomp.socket_families.contains(&SocketFamily::Unix) {
        "; a UNIX socket by a relative path (the file the sandbox uid's, with its umask) and an abstract name, each \
         bound and connected; a connect to an abstract name bound outside the sandbox refused"
    } else {
        ""
    };
    Ok(format!(
        "sbx carried out {tcp}; refused a wildcard bind and listen() on an unbound socket{unix}"
    ))
}

/// A directory for the probe child's socket file, the sandbox uid's.
struct ProbeDir(PathBuf);

impl ProbeDir {
    fn new(uid: u32, gid: u32) -> Result<ProbeDir, String> {
        let tmp = std::env::temp_dir();
        let template = CString::new(tmp.join("sbx-probe-XXXXXX").as_os_str().as_bytes())
            .map_err(|_| format!("{} contains a NUL byte", tmp.display()))?;
        let mut bytes = template.into_bytes_with_nul();
        // SAFETY: bytes is a writable NUL-terminated template.
        if unsafe { libc::mkdtemp(bytes.as_mut_ptr().cast()) }.is_null() {
            return Err(os_err(format!("mkdtemp in {}", tmp.display())));
        }
        bytes.pop();
        let dir = ProbeDir(PathBuf::from(OsStr::from_bytes(&bytes)));
        std::os::unix::fs::chown(&dir.0, Some(uid), Some(gid))
            .map_err(|e| format!("chown {} to {uid}:{gid}: {e}", dir.0.display()))?;
        Ok(dir)
    }
}

impl Drop for ProbeDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const PROBE_SOCKET: &str = "probe.sock";
const PROBE_UMASK: libc::mode_t = 0o077;

/// In the probe's forked supervisor: the test child, the dispatcher with
/// the egress filter, and what sbx should have seen.
fn probe_supervisor(p: &Policy, programs: Programs, egress: Arc<Egress>) -> Result<(), String> {
    // The refusals the child provokes are expected, not news.
    log::silence();
    let (uid, gid) = (p.process.uid, p.process.gid);
    let dir = ProbeDir::new(uid, gid)?;
    // SAFETY: getpid has no preconditions.
    let names = format!("sbx-probe/{}", unsafe { libc::getpid() });
    let outside_name = format!("{names}/outside");
    let outside = SocketAddr::from_abstract_name(outside_name.as_bytes()).map_err(|e| e.to_string())?;
    let _outside = UnixListener::bind_addr(&outside).map_err(|e| format!("binding @{outside_name} as root: {e}"))?;
    let mut sv = [0 as RawFd; 2];
    // SAFETY: sv has room for two descriptors.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return Err(os_err("socketpair"));
    }
    // SAFETY: both fds are new and owned by us.
    let (ours, theirs) = unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };
    // SAFETY: this process is still single-threaded; the child never returns.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(os_err("fork"));
    }
    if pid == 0 {
        drop(ours);
        probe_child(p, &programs, theirs.as_raw_fd(), &dir.0, &names, &outside);
    }
    drop(theirs);
    let stats = Arc::new(Stats::default());
    let result = (|| {
        let fd = match notify::recv_fd(ours.as_raw_fd())? {
            Received::Fd(fd) => fd,
            Received::Text(t) => return Err(t),
            Received::Eof => return Err("the test child exited before passing its listener".into()),
        };
        Dispatcher {
            listener: Arc::new(Listener::new(fd)?),
            table: programs.table.clone(),
            on_violation: p.seccomp.on_violation,
            egress: Some(egress),
            stats: Arc::clone(&stats),
        }
        .spawn()?;
        // The child's verdict: an error text, or the end of the socket when it exits.
        let mut pfd = libc::pollfd {
            fd: ours.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        if unsafe { libc::poll(&mut pfd, 1, 10_000) } != 1 {
            return Err("the test child did not finish within 10s".into());
        }
        match notify::recv_fd(ours.as_raw_fd())? {
            Received::Eof => Ok(()),
            Received::Text(t) => Err(t),
            Received::Fd(_) => Err("the test child sent a second descriptor".into()),
        }
    })();
    // SAFETY: killing our own test child (it may be blocked or already gone).
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let st = wait_child(pid)?;
    result?;
    if !(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0) {
        return Err(format!("the test child ended with wait status {st:#x}"));
    }
    let unix = p.seccomp.socket_families.contains(&SocketFamily::Unix);
    if unix {
        let f = dir.0.join(PROBE_SOCKET);
        let m = std::fs::symlink_metadata(&f).map_err(|e| format!("{}: {e}", f.display()))?;
        let mode = m.mode() & 0o777;
        if m.uid() != uid || m.gid() != gid || mode != 0o777 & !PROBE_UMASK {
            return Err(format!(
                "the socket file sbx bound is {}:{} mode {mode:o}, not {uid}:{gid} mode {:o} as the program's \
                 would be",
                m.uid(),
                m.gid(),
                0o777 & !PROBE_UMASK
            ));
        }
    }
    let mut want = vec![("bind".to_string(), 1), ("listen".to_string(), 1)];
    if unix {
        want.insert(0, ("connect".to_string(), 1));
        want.sort();
    }
    let got = stats.denials();
    if got != want {
        return Err(format!("sbx counted the denials {got:?}, not {want:?}"));
    }
    Ok(())
}

/// The probe's test child: drops to the sandbox's ids, installs the
/// prelude and the policy filter with the listener, hands the listener over,
/// then makes the calls. Never returns.
fn probe_child(p: &Policy, programs: &Programs, sock: RawFd, dir: &Path, names: &str, outside: &SocketAddr) -> ! {
    let (uid, gid) = (p.process.uid, p.process.gid);
    // SAFETY: identity switch and prctl in the forked child only.
    unsafe {
        if libc::geteuid() == 0
            && (libc::setgroups(0, std::ptr::null()) != 0
                || libc::setresgid(gid, gid, gid) != 0
                || libc::setresuid(uid, uid, uid) != 0)
        {
            report_and_exit(sock, &os_err(format!("switching to {uid}:{gid}")));
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            report_and_exit(sock, &os_err("prctl(PR_SET_NO_NEW_PRIVS)"));
        }
    }
    if let Err(e) = seccomp_layer::install_prelude(&programs.prelude) {
        report_and_exit(sock, &e);
    }
    let listener = match seccomp_layer::install_with_listener(&programs.main) {
        Ok(fd) => fd,
        Err(e) => report_and_exit(sock, &e),
    };
    if let Err(e) = notify::send_fd(sock, listener) {
        report_and_exit(sock, &e);
    }
    // SAFETY: closing our own descriptor.
    unsafe { libc::close(listener) };
    match probe_calls(p, dir, names, outside) {
        // SAFETY: terminate the child without running destructors.
        Ok(()) => unsafe { libc::_exit(0) },
        Err(e) => report_and_exit(sock, &e),
    }
}

/// What the probe's test child does under the filter.
fn probe_calls(p: &Policy, dir: &Path, names: &str, outside: &SocketAddr) -> Result<(), String> {
    let fams = &p.seccomp.socket_families;
    let (loopback, wildcard): (IpAddr, IpAddr) = if fams.contains(&SocketFamily::Inet) {
        (Ipv4Addr::LOCALHOST.into(), Ipv4Addr::UNSPECIFIED.into())
    } else {
        (Ipv6Addr::LOCALHOST.into(), Ipv6Addr::UNSPECIFIED.into())
    };
    match p.network.bind_tcp {
        BindTcp::Loopback => {
            let l = TcpListener::bind((loopback, 0)).map_err(|e| format!("a loopback listener: {e}"))?;
            let at = l.local_addr().map_err(|e| format!("getsockname: {e}"))?;
            TcpStream::connect(at).map_err(|e| format!("a connect to the sandbox's own listener {at}: {e}"))?;
            refused("a bind to the wildcard address", bind_ip(wildcard))?;
        }
        BindTcp::Ports(_) => refused("a bind to a loopback address with bind_tcp = []", bind_ip(loopback))?,
    }
    refused("listen() on an unbound TCP socket", listen_unbound(loopback))?;
    if fams.contains(&SocketFamily::Unix) {
        std::env::set_current_dir(dir).map_err(|e| format!("chdir {}: {e}", dir.display()))?;
        // SAFETY: plain umask.
        unsafe { libc::umask(PROBE_UMASK) };
        let _l = UnixListener::bind(PROBE_SOCKET).map_err(|e| format!("a UNIX socket bound to {PROBE_SOCKET}: {e}"))?;
        UnixStream::connect(PROBE_SOCKET).map_err(|e| format!("a connect to {PROBE_SOCKET}: {e}"))?;
        let own = SocketAddr::from_abstract_name(format!("{names}/own").as_bytes()).map_err(|e| e.to_string())?;
        let _o = UnixListener::bind_addr(&own).map_err(|e| format!("an abstract name, bound: {e}"))?;
        UnixStream::connect_addr(&own).map_err(|e| format!("a connect to an abstract name the sandbox bound: {e}"))?;
        refused(
            "a connect to an abstract name bound outside the sandbox",
            UnixStream::connect_addr(outside).map(|_| ()),
        )?;
    }
    Ok(())
}

fn refused(what: &str, r: std::io::Result<()>) -> Result<(), String> {
    match r {
        Err(e) if e.raw_os_error() == Some(libc::EACCES) => Ok(()),
        Err(e) => Err(format!("{what} failed with {e}, where sbx refuses it with EACCES")),
        Ok(()) => Err(format!("{what} succeeded; sbx must refuse it")),
    }
}

fn tcp_socket(ip: IpAddr) -> std::io::Result<OwnedFd> {
    let af = if ip.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    // SAFETY: plain socket(2); the fd is owned below.
    let fd = unsafe { libc::socket(af, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is new and ours.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// bind(2) a fresh TCP socket to `ip`, port 0.
fn bind_ip(ip: IpAddr) -> std::io::Result<()> {
    let s = tcp_socket(ip)?;
    // SAFETY: zeroed sockaddr_storage is valid; the address is written below.
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match ip {
        IpAddr::V4(v4) => {
            // SAFETY: sockaddr_storage has room for a sockaddr_in.
            let sin = unsafe { &mut *(&mut ss as *mut _ as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_addr.s_addr = u32::from_ne_bytes(v4.octets());
            std::mem::size_of::<libc::sockaddr_in>()
        }
        IpAddr::V6(v6) => {
            // SAFETY: sockaddr_storage has room for a sockaddr_in6.
            let sin6 = unsafe { &mut *(&mut ss as *mut _ as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_addr.s6_addr = v6.octets();
            std::mem::size_of::<libc::sockaddr_in6>()
        }
    };
    // SAFETY: ss holds a valid address of len bytes.
    if unsafe {
        libc::bind(
            s.as_raw_fd(),
            &ss as *const _ as *const libc::sockaddr,
            len as libc::socklen_t,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// listen(2) on a fresh, unbound TCP socket.
fn listen_unbound(ip: IpAddr) -> std::io::Result<()> {
    let s = tcp_socket(ip)?;
    // SAFETY: plain listen on our fd.
    if unsafe { libc::listen(s.as_raw_fd(), 1) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
