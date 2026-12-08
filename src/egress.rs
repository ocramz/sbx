//! Egress filter for network.mode = "egress": decides every connect(2) made
//! in the sandbox, and without Landlock every bind(2) and listen(2) too.
//!
//! The decision is made on a private copy of the destination and carried out
//! by the supervisor itself, on the caller's socket obtained with
//! pidfd_getfd(2). The kernel never re-reads the caller's memory for an IP
//! destination, so a racing thread cannot swap the address after the check.
//!
//! With Landlock, connect() on sockets of other families (AF_UNIX, ...) is
//! left to the kernel with SECCOMP_USER_NOTIF_FLAG_CONTINUE. That is safe
//! even if another thread swaps an IP socket into the same fd number in the
//! meantime: the sandbox can only hold TCP sockets (seccomp refuses every
//! other IP socket type and MSG_FASTOPEN), and Landlock denies any TCP
//! connect made from inside the sandbox, so the kernel-side connect would
//! fail with EACCES. Landlock also limits binds to network.bind_tcp.
//!
//! With landlock.abi = "off" nothing would stop such a connect or bind, so
//! sbx carries out bind, listen and a UNIX connect itself too (local.rs
//! decides), each in a thread that acts as the program would: its working
//! directory and umask, the sandbox's ids and no capabilities.
//!
//! Allowed destinations: CIDR rules, addresses learned from DNS answers to
//! names matching domain rules (see dns.rs), the DNS proxy itself, and
//! without Landlock the sandbox's own loopback listeners.

use crate::local::{self, Decision, IpFamily, Own, Refusal, Sock, TcpBinds, Verdict};
use crate::log::{self, errno, os_err, raise_fatal};
use crate::net::{classify, parse_sockaddr, AddrClass, AnswerScope, ConnectTarget};
use crate::notify::{comm_of, deny, describe, pidfd_open_thread, Listener, Stats};
use crate::policy::{BindTcp, CompiledRule, EgressTarget, LandlockAbi, Policy, Violation};
use crate::procfs;
use crate::seccomp_layer::NetCall;
use crate::supervisor::{capget, CapData, CapHeader, LINUX_CAPABILITY_VERSION_3};
use std::collections::{BTreeSet, HashMap};
use std::ffi::CString;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, RwLock, RwLockReadGuard};

/// Largest sockaddr the kernel accepts (sizeof(struct sockaddr_storage)).
const MAX_SOCKADDR: u32 = 128;

#[derive(Default)]
struct Learned {
    ports: BTreeSet<u16>,
    names: BTreeSet<String>,
}

pub struct Egress {
    rules: Vec<CompiledRule>,
    dns_listen: Option<SocketAddr>,
    answer_scopes: Vec<AnswerScope>,
    learned: RwLock<HashMap<IpAddr, Learned>>,
    on_violation: Violation,
    local: Local,
}

/// Who carries out the calls that stay on this host.
enum Local {
    /// Landlock denies TCP connects made from inside the sandbox, which
    /// makes CONTINUE safe for connect() on non-IP sockets. bind and listen
    /// never reach sbx: Landlock limits TCP binds to network.bind_tcp.
    Landlock,
    /// No Landlock: sbx carries out bind, listen and a UNIX connect itself.
    CarriedOut(Carried),
}

struct Carried {
    tcp: TcpBinds,
    /// The sandbox's ids, for the threads that act as the program.
    uid: u32,
    gid: u32,
    own: RwLock<Own>,
}

impl Carried {
    fn own(&self) -> Result<RwLockReadGuard<'_, Own>, String> {
        self.own
            .read()
            .map_err(|_| "egress: the lock on the sandbox's own sockets is poisoned".to_string())
    }
}

impl Egress {
    pub fn new(p: &Policy) -> Result<Self, String> {
        let carried = |tcp| {
            Local::CarriedOut(Carried {
                tcp,
                uid: p.process.uid,
                gid: p.process.gid,
                own: RwLock::new(Own::default()),
            })
        };
        let local = match (p.landlock.abi, &p.network.bind_tcp) {
            (LandlockAbi::V(_), BindTcp::Ports(_)) => Local::Landlock,
            (LandlockAbi::Off, BindTcp::Loopback) => carried(TcpBinds::Loopback),
            (LandlockAbi::Off, BindTcp::Ports(ports)) if ports.is_empty() => carried(TcpBinds::None),
            (LandlockAbi::Off, BindTcp::Ports(_)) | (LandlockAbi::V(_), BindTcp::Loopback) => {
                return Err("BUG: network.bind_tcp does not fit landlock.abi; validation should have refused it".into())
            }
        };
        Ok(Egress {
            rules: p.egress_rules(),
            dns_listen: p.network.dns.as_ref().map(|d| d.listen),
            answer_scopes: p
                .network
                .dns
                .as_ref()
                .map(|d| d.answer_scopes.clone())
                .unwrap_or_default(),
            learned: RwLock::new(HashMap::new()),
            on_violation: p.seccomp.on_violation,
            local,
        })
    }

    pub fn summary(&self) -> String {
        let rules: Vec<String> = self.rules.iter().map(|r| r.to_string()).collect();
        format!(
            "egress: {} rule(s): {}{}{}",
            rules.len(),
            rules.join("; "),
            self.dns_listen
                .map(|d| format!("; DNS proxy on {d} (TCP)"))
                .unwrap_or_default(),
            match &self.local {
                Local::Landlock => "",
                Local::CarriedOut(Carried {
                    tcp: TcpBinds::Loopback,
                    ..
                }) => "; without Landlock sbx carries out bind (TCP: loopback only), listen and UNIX connect",
                Local::CarriedOut(Carried {
                    tcp: TcpBinds::None, ..
                }) => "; without Landlock sbx carries out UNIX bind, listen and connect (no TCP binds)",
            }
        )
    }

    /// Ports allowed for a DNS name by the domain rules (empty: name not allowed).
    pub fn domain_ports(&self, labels: &[String]) -> BTreeSet<u16> {
        let mut ports = BTreeSet::new();
        for r in &self.rules {
            if let EgressTarget::Domain(d) = &r.target {
                if d.matches(labels) {
                    ports.extend(&r.ports);
                }
            }
        }
        ports
    }

    /// Add an address from an answer to an allowed DNS query. It stays allowed
    /// (for those ports) until sbx exits. Returns whether it was new, or why
    /// it was refused.
    pub fn learn(&self, ip: IpAddr, ports: &BTreeSet<u16>, name: &str) -> Result<bool, String> {
        match classify(ip) {
            AddrClass::Never(why) => Err(format!("{why} addresses are never learned from DNS")),
            AddrClass::Scope(s) if !self.answer_scopes.contains(&s) => {
                Err(format!("{s:?} addresses are not listed in network.dns.answer_scopes").to_lowercase())
            }
            AddrClass::Scope(_) => {
                let mut m = self
                    .learned
                    .write()
                    .map_err(|_| "egress allow-set lock poisoned".to_string())?;
                let e = m.entry(ip).or_default();
                let new = ports.iter().any(|p| !e.ports.contains(p));
                e.ports.extend(ports);
                e.names.insert(name.to_string());
                Ok(new)
            }
        }
    }

    /// Why the destination is allowed, or why it is not.
    fn decide(&self, ip: IpAddr, port: u16) -> Result<String, String> {
        if let Some(d) = self.dns_listen {
            if ip == d.ip() && port == d.port() {
                return Ok("sbx DNS proxy".into());
            }
        }
        if let Local::CarriedOut(c) = &self.local {
            if c.own()?.listener(ip, port) {
                return Ok("the sandbox's own listener".into());
            }
        }
        for r in &self.rules {
            if let EgressTarget::Cidr(c) = &r.target {
                if c.contains(ip) && r.ports.contains(&port) {
                    return Ok(format!("rule {r}"));
                }
            }
        }
        let learned = self
            .learned
            .read()
            .map_err(|_| "egress allow-set lock poisoned".to_string())?;
        if let Some(l) = learned.get(&ip) {
            let names: Vec<&str> = l.names.iter().map(String::as_str).collect();
            if l.ports.contains(&port) {
                return Ok(format!("DNS answer for {}", names.join(", ")));
            }
            return Err(format!(
                "{ip} was resolved for {} but port {port} is not allowed for that name",
                names.join(", ")
            ));
        }
        Err("no egress rule matches (and no allowed DNS answer returned this address)".into())
    }

    /// A notification the dispatcher routed here. Every path answers the
    /// caller, unless it is gone, so no thread is left blocked.
    pub fn handle(
        self: &Arc<Self>,
        call: NetCall,
        l: &Arc<Listener>,
        n: &libc::seccomp_notif,
        stats: &Arc<Stats>,
    ) -> Result<(), String> {
        let carried = match (&self.local, call) {
            (_, NetCall::Connect) => None,
            (Local::CarriedOut(c), NetCall::Bind | NetCall::Listen) => Some(c),
            (Local::Landlock, _) => {
                return self.internal(l, n, call, "BUG: seccomp sent a bind or listen with Landlock on")
            }
        };
        let Some(t) = self.take(l, n, call)? else {
            return Ok(());
        };
        match (call, carried) {
            (NetCall::Connect, _) => self.connect(l, n, stats, t),
            (NetCall::Bind, Some(c)) => {
                let Some(bytes) = self.read_addr(l, n, call)? else {
                    return Ok(());
                };
                let d = local::bind(t.kind, &bytes, c.tcp);
                self.apply(l, n, stats, t, call, d, Act::Bind(bytes))
            }
            (NetCall::Listen, Some(c)) => {
                let cookie = match cookie(&t.sock) {
                    Ok(v) => v,
                    Err(e) => return self.internal(l, n, call, &format!("getsockopt(SO_COOKIE): {}", err_text(e))),
                };
                let verdict = local::listen(t.kind, cookie, &*c.own()?);
                let backlog = n.data.args[1] as u32 as libc::c_int;
                self.apply(
                    l,
                    n,
                    stats,
                    t,
                    call,
                    Decision { verdict, addr: None },
                    Act::Listen(backlog),
                )
            }
            (NetCall::Bind | NetCall::Listen, None) => self.internal(l, n, call, "BUG: no local calls"),
        }
    }

    /// 1. Pin the calling thread: the pidfd stays valid even if the tid is
    ///    reused, and ID_VALID proves the caller was still waiting when we
    ///    opened it.
    /// 2. Take our own reference to the caller's socket, from the caller's
    ///    own fd table, and read what it is from that reference.
    ///
    /// `Ok(None)`: the call is answered, or its caller gone.
    fn take(&self, l: &Listener, n: &libc::seccomp_notif, call: NetCall) -> Result<Option<Taken>, String> {
        let tid = n.pid as i32;
        let fd_num = n.data.args[0] as u32 as i32;
        let pidfd = match pidfd_open_thread(tid) {
            Ok(fd) => fd,
            Err(e) => {
                let why = format!("pidfd_open(tid {tid}, PIDFD_THREAD): {}", err_text(e));
                return self.internal(l, n, call, &why).map(|_| None);
            }
        };
        if !l.id_valid(n.id) {
            return Ok(None);
        }
        let sock = match pidfd_getfd(&pidfd, fd_num) {
            Ok(s) => s,
            Err(libc::EBADF) => return l.respond(n.id, libc::EBADF, 0).map(|_| None),
            Err(e) => {
                let why = format!("pidfd_getfd(tid {tid}, fd {fd_num}): {}", err_text(e));
                return self.internal(l, n, call, &why).map(|_| None);
            }
        };
        let domain = match sockopt(&sock, libc::SO_DOMAIN) {
            Ok(d) => d,
            Err(libc::ENOTSOCK) => return l.respond(n.id, libc::ENOTSOCK, 0).map(|_| None),
            Err(e) => {
                let why = format!("getsockopt(SO_DOMAIN): {}", err_text(e));
                return self.internal(l, n, call, &why).map(|_| None);
            }
        };
        let kind = match domain {
            libc::AF_INET | libc::AF_INET6 => Sock::of(
                domain,
                sockopt(&sock, libc::SO_TYPE).unwrap_or(-1),
                sockopt(&sock, libc::SO_PROTOCOL).unwrap_or(-1),
            ),
            _ => Sock::of(domain, -1, -1),
        };
        Ok(Some(Taken { tid, sock, kind }))
    }

    /// 3. Our private copy of the caller's address (arguments 1 and 2),
    ///    read while it waits. `Ok(None)`: the call is answered.
    fn read_addr(&self, l: &Listener, n: &libc::seccomp_notif, call: NetCall) -> Result<Option<Vec<u8>>, String> {
        let tid = n.pid as i32;
        let (addr_ptr, addr_len) = (n.data.args[1], n.data.args[2] as u32);
        if !(2..=MAX_SOCKADDR).contains(&addr_len) {
            return l.respond(n.id, libc::EINVAL, 0).map(|_| None);
        }
        let bytes = match read_memory(tid, addr_ptr, addr_len as usize) {
            Ok(b) => b,
            Err(libc::ESRCH) => {
                return self
                    .internal(l, n, call, &format!("process_vm_readv(tid {tid}): no such task"))
                    .map(|_| None)
            }
            Err(libc::EPERM) => {
                let why = format!("process_vm_readv(pid {tid}): permission denied (CAP_SYS_PTRACE?)");
                return self.internal(l, n, call, &why).map(|_| None);
            }
            Err(_) => return l.respond(n.id, libc::EFAULT, 0).map(|_| None),
        };
        if !l.id_valid(n.id) {
            return Ok(None);
        }
        Ok(Some(bytes))
    }

    fn connect(
        self: &Arc<Self>,
        l: &Arc<Listener>,
        n: &libc::seccomp_notif,
        stats: &Arc<Stats>,
        t: Taken,
    ) -> Result<(), String> {
        let call = NetCall::Connect;
        match (t.kind, &self.local) {
            (Sock::Tcp(fam), _) => self.connect_ip(l, n, stats, t.tid, t.sock, fam),
            (Sock::Unix | Sock::Other(_), Local::Landlock) => l.respond_continue(n.id),
            (Sock::Unix, Local::CarriedOut(c)) => {
                let Some(bytes) = self.read_addr(l, n, call)? else {
                    return Ok(());
                };
                let d = local::connect_unix(&bytes, &*c.own()?);
                self.apply(l, n, stats, t, call, d, Act::Connect(bytes))
            }
            (Sock::OtherIp, _) => {
                let why = Refusal::OtherIp.to_string();
                deny(l, stats, self.on_violation, n, "connect", &why, libc::EACCES)
            }
            (Sock::Other(d), Local::CarriedOut(_)) => {
                let why = Refusal::Family(d).to_string();
                deny(l, stats, self.on_violation, n, "connect", &why, libc::EACCES)
            }
        }
    }

    fn connect_ip(
        self: &Arc<Self>,
        l: &Arc<Listener>,
        n: &libc::seccomp_notif,
        stats: &Arc<Stats>,
        tid: i32,
        sock: OwnedFd,
        fam: IpFamily,
    ) -> Result<(), String> {
        let id = n.id;
        let Some(bytes) = self.read_addr(l, n, NetCall::Connect)? else {
            return Ok(());
        };
        let target = match parse_sockaddr(&bytes) {
            Ok(t) => t,
            Err(e) => return l.respond(id, e, 0),
        };
        match (fam, target) {
            (_, ConnectTarget::Unspec) => return l.respond(id, connect_fd(&sock, &bytes), 0),
            (IpFamily::V4, ConnectTarget::V4(_)) | (IpFamily::V6, ConnectTarget::V6(_)) => {}
            _ => return l.respond(id, libc::EAFNOSUPPORT, 0),
        }
        let Some((ip, port)) = target.effective() else {
            return l.respond(id, libc::EINVAL, 0);
        };
        let what = format!("connect to {}", SocketAddr::new(ip, port));
        if ip.is_unspecified() {
            let why = "the unspecified address would reach this host; name the address explicitly";
            return deny(l, stats, self.on_violation, n, &what, why, libc::EACCES);
        }
        let why = match self.decide(ip, port) {
            Ok(why) => why,
            Err(why) => return deny(l, stats, self.on_violation, n, &what, &why, libc::EACCES),
        };
        if stats.first(format!("allowed {what} for {}", comm_of(tid))) {
            log::info(format!("egress: allowed {what} for {} ({why})", describe(tid)));
        }

        // 4. Connect the caller's socket ourselves, with our copy of the address.
        if nonblocking(&sock)? {
            return l.respond(id, connect_fd(&sock, &bytes), 0);
        }
        let l2 = Arc::clone(l);
        let spawned = std::thread::Builder::new().name("sbx-connect".into()).spawn(move || {
            let err = connect_fd(&sock, &bytes);
            if let Err(e) = l2.respond(id, err, 0) {
                raise_fatal(&format!("egress: {e}"));
            }
        });
        if let Err(e) = spawned {
            l.respond(id, libc::EAGAIN, 0)?;
            return Err(format!("egress: cannot start a thread for a blocking connect: {e}"));
        }
        Ok(())
    }

    /// A decision on a bind, listen or UNIX connect.
    #[expect(clippy::too_many_arguments, reason = "the notification, its socket and its decision")]
    fn apply(
        self: &Arc<Self>,
        l: &Arc<Listener>,
        n: &libc::seccomp_notif,
        stats: &Arc<Stats>,
        t: Taken,
        call: NetCall,
        d: Decision,
        act: Act,
    ) -> Result<(), String> {
        let kind = t.kind.noun();
        let what = match &d.addr {
            None => format!("{} on {kind}", call.name()),
            Some(a) => format!("{} to {a}", call.name()),
        };
        match d.verdict {
            Verdict::Fail(e) => l.respond(n.id, e, 0),
            Verdict::Refuse(r) => deny(l, stats, self.on_violation, n, &what, &r.to_string(), libc::EACCES),
            Verdict::CarryOut => {
                if stats.first(format!("carried out {} on {kind} for {}", call.name(), comm_of(t.tid))) {
                    log::info(format!("egress: carrying out {what} for {}", describe(t.tid)));
                }
                self.carry_out(l, n, stats, t, call, act)
            }
        }
    }

    /// 4. Make the call ourselves, on our reference, with our copy of the
    ///    address, in a thread that acts as the program. It records what the
    ///    sandbox bound or listens on before it answers, so the program's
    ///    next call sees it.
    fn carry_out(
        self: &Arc<Self>,
        l: &Arc<Listener>,
        n: &libc::seccomp_notif,
        stats: &Arc<Stats>,
        t: Taken,
        call: NetCall,
        act: Act,
    ) -> Result<(), String> {
        let Local::CarriedOut(c) = &self.local else {
            return self.internal(l, n, call, "BUG: a call to carry out with Landlock on");
        };
        let ctx = match AsProgram::open(t.tid, c.uid, c.gid) {
            Ok(ctx) => ctx,
            Err(e) => return self.internal(l, n, call, &e),
        };
        // The working directory and umask are the caller's: it still waits.
        if !l.id_valid(n.id) {
            return Ok(());
        }
        let (me, l2, stats, id) = (Arc::clone(self), Arc::clone(l), Arc::clone(stats), n.id);
        let who = describe(t.tid);
        let spawned = std::thread::Builder::new().name("sbx-local".into()).spawn(move || {
            let err = match ctx.enter() {
                Ok(()) => act.run(&t.sock),
                Err(e) => {
                    log::error(format!(
                        "egress: cannot act as the program for {}'s {}: {e}; refusing it",
                        who,
                        call.name()
                    ));
                    libc::EPERM
                }
            };
            if err == 0 {
                me.record(&t, &act, &who, &stats);
            }
            if let Err(e) = l2.respond(id, err, 0) {
                raise_fatal(&format!("egress: {e}"));
            }
        });
        if let Err(e) = spawned {
            l.respond(n.id, libc::EAGAIN, 0)?;
            return Err(format!(
                "egress: cannot start a thread to carry out a {}: {e}",
                call.name()
            ));
        }
        Ok(())
    }

    /// What a successful call gave the sandbox: a TCP socket sbx bound (by
    /// its cookie), a TCP listener (its address), an abstract name.
    fn record(&self, t: &Taken, act: &Act, who: &str, stats: &Stats) {
        let Local::CarriedOut(c) = &self.local else {
            return;
        };
        let Ok(mut own) = c.own.write() else {
            log::error("egress: the lock on the sandbox's own sockets is poisoned");
            return;
        };
        match (t.kind, act) {
            (Sock::Tcp(_), Act::Bind(_)) => match cookie(&t.sock) {
                Ok(v) => own.bound(v),
                Err(e) => log::error(format!(
                    "egress: getsockopt(SO_COOKIE) on a socket bound for {who}: {}; listen() on it will be refused",
                    err_text(e)
                )),
            },
            (Sock::Tcp(_), Act::Listen(_)) => match sock_name(&t.sock).map(|b| parse_sockaddr(&b)) {
                Ok(Ok(target)) => match target.effective() {
                    Some((ip, port)) if own.listening(ip, port) => {
                        let at = SocketAddr::new(ip, port);
                        if stats.first(format!("listens on {at} for {}", comm_of(t.tid))) {
                            log::info(format!("egress: {who} listens on {at}"));
                        }
                    }
                    other => log::error(format!(
                        "BUG: {who} listens on {other:?}, which is not a loopback address; sbx bound it"
                    )),
                },
                Ok(Err(e)) | Err(e) => log::error(format!(
                    "egress: reading the address {who} listens on: {}; connects to it need a rule",
                    err_text(e)
                )),
            },
            (Sock::Unix, Act::Bind(_)) => match sock_name(&t.sock) {
                Ok(b) => {
                    if let Some(name) = local::abstract_name(&b) {
                        own.named(name);
                    }
                }
                Err(e) => log::error(format!(
                    "egress: reading the name bound for {who}: {}; connects to it will be refused",
                    err_text(e)
                )),
            },
            _ => {}
        }
    }

    /// An sbx-side failure while handling a call: the call is refused and
    /// the failure logged.
    fn internal(&self, l: &Listener, n: &libc::seccomp_notif, call: NetCall, what: &str) -> Result<(), String> {
        if !l.id_valid(n.id) {
            return Ok(()); // the caller is gone; nothing to report
        }
        log::error(format!(
            "egress: cannot decide {} for {}: {what}; refusing it",
            call.name(),
            describe(n.pid as i32)
        ));
        l.respond(n.id, libc::EPERM, 0)
    }
}

/// The caller's socket: our own reference to it, and what it is.
struct Taken {
    tid: i32,
    sock: OwnedFd,
    kind: Sock,
}

/// A call sbx makes for the sandbox, with its copy of the address.
enum Act {
    Bind(Vec<u8>),
    Listen(libc::c_int),
    Connect(Vec<u8>),
}

impl Act {
    /// The call on our reference: 0 or the errno. A blocking connect blocks
    /// this thread, as it would the program.
    fn run(&self, fd: &OwnedFd) -> i32 {
        match self {
            Act::Bind(addr) => bind_fd(fd, addr),
            Act::Listen(backlog) => {
                // SAFETY: plain listen on our fd.
                if unsafe { libc::listen(fd.as_raw_fd(), *backlog) } == 0 {
                    0
                } else {
                    errno()
                }
            }
            Act::Connect(addr) => connect_fd(fd, addr),
        }
    }
}

/// What a thread needs to make a call as the program would: the caller's
/// working directory and umask, and the sandbox's ids.
struct AsProgram {
    cwd: OwnedFd,
    umask: libc::mode_t,
    uid: u32,
    gid: u32,
}

impl AsProgram {
    /// Read while the caller waits; the caller checks ID_VALID afterwards.
    fn open(tid: i32, uid: u32, gid: u32) -> Result<Self, String> {
        let path = format!("/proc/{tid}/cwd");
        let c = CString::new(path.clone()).map_err(|_| "BUG: NUL in a /proc path".to_string())?;
        // SAFETY: c is a valid C string; the fd is owned below.
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(os_err(format!("open {path}")));
        }
        // SAFETY: fd is new and ours.
        let cwd = unsafe { OwnedFd::from_raw_fd(fd) };
        let status =
            std::fs::read(format!("/proc/{tid}/status")).map_err(|e| format!("read /proc/{tid}/status: {e}"))?;
        let umask = procfs::status_text(&status, "Umask:")
            .and_then(|v| libc::mode_t::from_str_radix(v.trim(), 8).ok())
            .ok_or_else(|| format!("/proc/{tid}/status has no Umask line"))?;
        Ok(AsProgram { cwd, umask, uid, gid })
    }

    /// In a fresh thread, before the call: a filesystem context of its own,
    /// in the caller's working directory with its umask, then the sandbox's
    /// filesystem ids, no supplementary groups and no capabilities. So file
    /// permissions decide as they would for the program, and a file the call
    /// creates is the sandbox's. The uid stays 0, so the sandbox cannot
    /// signal this thread. Raw syscalls: they change this thread alone
    /// (libc's setgroups and set*id change every thread).
    fn enter(&self) -> Result<(), String> {
        // SAFETY: syscalls that change this thread's own fs context and credentials.
        unsafe {
            if libc::syscall(libc::SYS_unshare, libc::CLONE_FS) != 0 {
                return Err(os_err("unshare(CLONE_FS)"));
            }
            if libc::fchdir(self.cwd.as_raw_fd()) != 0 {
                return Err(os_err("fchdir to the caller's working directory"));
            }
            libc::umask(self.umask);
            if libc::syscall(libc::SYS_setgroups, 0, std::ptr::null::<libc::gid_t>()) != 0 {
                return Err(os_err("setgroups([])"));
            }
            // setfs[ug]id return the previous id, so the second call shows whether the first worked.
            libc::syscall(libc::SYS_setfsgid, self.gid);
            if libc::syscall(libc::SYS_setfsgid, self.gid) != libc::c_long::from(self.gid) {
                return Err(format!("setfsgid({}) failed", self.gid));
            }
            libc::syscall(libc::SYS_setfsuid, self.uid);
            if libc::syscall(libc::SYS_setfsuid, self.uid) != libc::c_long::from(self.uid) {
                return Err(format!("setfsuid({}) failed", self.uid));
            }
            let hdr = CapHeader {
                version: LINUX_CAPABILITY_VERSION_3,
                pid: 0,
            };
            let zero = [CapData::default(); 2];
            if libc::syscall(libc::SYS_capset, &hdr, zero.as_ptr()) != 0 {
                return Err(os_err("capset(no capabilities)"));
            }
        }
        if capget()? != [CapData::default(); 2] {
            return Err("capabilities remain after dropping them".into());
        }
        Ok(())
    }
}

fn err_text(e: i32) -> std::io::Error {
    std::io::Error::from_raw_os_error(e)
}

pub fn pidfd_getfd(pidfd: &OwnedFd, fd: i32) -> Result<OwnedFd, i32> {
    if fd < 0 {
        return Err(libc::EBADF);
    }
    // SAFETY: plain syscall; the returned fd (close-on-exec) is owned below.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), fd, 0) };
    if r < 0 {
        return Err(errno());
    }
    // SAFETY: r is a new fd owned by us.
    Ok(unsafe { OwnedFd::from_raw_fd(r as RawFd) })
}

fn sockopt(fd: &OwnedFd, opt: i32) -> Result<i32, i32> {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: v and len are valid for the duration of the call.
    let r = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            opt,
            &mut v as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if r != 0 {
        return Err(errno());
    }
    Ok(v)
}

/// The socket's SO_COOKIE: an id the kernel never gives another socket.
fn cookie(fd: &OwnedFd) -> Result<u64, i32> {
    let mut v: u64 = 0;
    let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
    // SAFETY: v and len are valid for the duration of the call.
    let r = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_COOKIE,
            &mut v as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if r != 0 {
        return Err(errno());
    }
    Ok(v)
}

/// getsockname(2) on our reference: the address bytes.
fn sock_name(fd: &OwnedFd) -> Result<Vec<u8>, i32> {
    let mut buf = [0u8; MAX_SOCKADDR as usize];
    let mut len = MAX_SOCKADDR as libc::socklen_t;
    // SAFETY: buf has room for len bytes.
    let r = unsafe { libc::getsockname(fd.as_raw_fd(), buf.as_mut_ptr() as *mut libc::sockaddr, &mut len) };
    if r != 0 {
        return Err(errno());
    }
    Ok(buf[..(len as usize).min(buf.len())].to_vec())
}

fn nonblocking(fd: &OwnedFd) -> Result<bool, String> {
    // SAFETY: plain fcntl on our fd.
    let fl = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if fl < 0 {
        return Err(os_err("fcntl(F_GETFL) on the sandbox's socket"));
    }
    Ok(fl & libc::O_NONBLOCK != 0)
}

/// connect(2) on our reference to the caller's socket; returns 0 or errno.
fn connect_fd(fd: &OwnedFd, addr: &[u8]) -> i32 {
    // SAFETY: addr is a live buffer of the given length.
    let r = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            addr.as_ptr() as *const libc::sockaddr,
            addr.len() as libc::socklen_t,
        )
    };
    if r == 0 {
        0
    } else {
        errno()
    }
}

/// bind(2) on our reference to the caller's socket; returns 0 or errno.
fn bind_fd(fd: &OwnedFd, addr: &[u8]) -> i32 {
    // SAFETY: addr is a live buffer of the given length.
    let r = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            addr.as_ptr() as *const libc::sockaddr,
            addr.len() as libc::socklen_t,
        )
    };
    if r == 0 {
        0
    } else {
        errno()
    }
}

/// Copy `len` bytes at `addr` out of task `tid`'s memory.
pub fn read_memory(tid: i32, addr: u64, len: usize) -> Result<Vec<u8>, i32> {
    let mut buf = vec![0u8; len];
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: len,
    };
    let remote = libc::iovec {
        iov_base: addr as *mut libc::c_void,
        iov_len: len,
    };
    // SAFETY: local points to len writable bytes; remote is only read by the kernel.
    let r = unsafe { libc::process_vm_readv(tid, &local, 1, &remote, 1, 0) };
    if r < 0 {
        return Err(errno());
    }
    if r as usize != len {
        return Err(libc::EFAULT);
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;

    fn egress(rules: &str, scopes: &str) -> Egress {
        let src = crate::policy::tests::MINIMAL
            .replacen("mode = \"none\"", "mode = \"egress\"", 1)
            .replacen("egress = []", &format!("egress = [{rules}]"), 1)
            .replacen(
                "[seccomp]",
                &format!(
                    "[network.dns]\nlisten = \"127.0.0.53:53\"\nupstream = \"127.0.0.1:5353\"\nupstream_transport = \"tcp\"\n\
                     resolv_conf = \"verify\"\ntimeout_ms = 1000\nanswer_scopes = [{scopes}]\n[seccomp]"
                ),
                1,
            );
        Egress::new(&Policy::parse(&src, std::path::Path::new("t.toml")).unwrap()).unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn decisions() {
        let e = egress(
            r#"{ cidr = "10.0.0.0/8", ports = [5432] }, { domain = "*.example.com", ports = [443] }"#,
            "\"global\", \"loopback\"",
        );
        assert!(e.decide(ip("10.1.2.3"), 5432).is_ok());
        assert!(e.decide(ip("10.1.2.3"), 443).is_err());
        assert!(e.decide(ip("127.0.0.53"), 53).is_ok(), "the DNS proxy is reachable");
        assert!(e.decide(ip("127.0.0.53"), 80).is_err());
        assert!(e.decide(ip("93.184.215.14"), 443).is_err(), "not learned yet");

        let name = crate::net::parse_name("www.example.com").unwrap();
        let ports = e.domain_ports(&name);
        assert_eq!(ports.iter().copied().collect::<Vec<_>>(), vec![443]);
        assert!(e
            .domain_ports(&crate::net::parse_name("example.com").unwrap())
            .is_empty());

        assert_eq!(e.learn(ip("93.184.215.14"), &ports, "www.example.com"), Ok(true));
        assert_eq!(e.learn(ip("93.184.215.14"), &ports, "www.example.com"), Ok(false));
        assert!(e.decide(ip("93.184.215.14"), 443).is_ok());
        assert!(e.decide(ip("93.184.215.14"), 80).unwrap_err().contains("port 80"));
    }

    /// An egress policy without Landlock, with `bind_tcp` as given.
    fn without_landlock(bind_tcp: &str) -> Result<Egress, String> {
        let src = crate::policy::tests::without_landlock(crate::policy::tests::MINIMAL)
            .replacen("mode = \"none\"", "mode = \"egress\"", 1)
            .replacen("egress = []", "egress = [{ cidr = \"10.0.0.0/8\", ports = [443] }]", 1)
            .replacen("bind_tcp = []", &format!("bind_tcp = {bind_tcp}"), 1);
        Egress::new(&Policy::parse(&src, std::path::Path::new("t.toml")).unwrap())
    }

    fn listening(e: &Egress, at: &str, port: u16) {
        let Local::CarriedOut(c) = &e.local else {
            panic!("no local calls with Landlock");
        };
        assert!(c.own.write().unwrap().listening(ip(at), port));
    }

    #[test]
    fn a_loopback_connect_reaches_the_sandboxs_own_listener_and_nothing_else() {
        let e = without_landlock("\"loopback\"").unwrap();
        assert!(e.decide(ip("127.0.0.1"), 8000).is_err(), "nothing listens yet");
        listening(&e, "127.0.0.1", 8000);
        assert_eq!(e.decide(ip("127.0.0.1"), 8000), Ok("the sandbox's own listener".into()));
        assert!(e.decide(ip("::ffff:127.0.0.1"), 8000).is_ok(), "the IPv4-mapped form");
        assert!(e.decide(ip("127.0.0.1"), 8001).is_err());
        assert!(e.decide(ip("127.0.0.2"), 8000).is_err(), "another loopback address");
        assert!(e.decide(ip("::1"), 8000).is_err());
        assert!(e.decide(ip("10.1.2.3"), 443).is_ok(), "the rules still apply");
    }

    #[test]
    fn local_calls_follow_landlock_and_bind_tcp() {
        let kind = |e: Egress| match e.local {
            Local::Landlock => None,
            Local::CarriedOut(c) => Some(c.tcp),
        };
        assert_eq!(
            kind(without_landlock("\"loopback\"").unwrap()),
            Some(TcpBinds::Loopback)
        );
        assert_eq!(kind(without_landlock("[]").unwrap()), Some(TcpBinds::None));
        assert!(without_landlock("[8080]").is_err(), "ports need Landlock");
        assert_eq!(
            kind(egress(r#"{ cidr = "10.0.0.0/8", ports = [443] }"#, "\"global\"")),
            None
        );
    }

    #[test]
    fn answers_outside_the_scopes_are_not_learned() {
        let e = egress(r#"{ domain = "a.example.com", ports = [443] }"#, "\"global\"");
        let p: BTreeSet<u16> = [443].into();
        assert!(e
            .learn(ip("169.254.169.254"), &p, "a.example.com")
            .unwrap_err()
            .contains("never"));
        assert!(e
            .learn(ip("10.0.0.1"), &p, "a.example.com")
            .unwrap_err()
            .contains("answer_scopes"));
        assert!(e.learn(ip("127.0.0.1"), &p, "a.example.com").is_err());
        assert!(e.decide(ip("10.0.0.1"), 443).is_err());
    }
}
