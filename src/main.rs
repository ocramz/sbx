//! sbx: run an untrusted program under Landlock + seccomp.
//!
//!   sbx run [OPTIONS] -- PROGRAM [ARGS...]   run sandboxed (container ENTRYPOINT)
//!   sbx probe [OPTIONS]                      check that this kernel/container can enforce the policy
//!   sbx policy [OPTIONS]                     validate and print the effective policy

mod capabilities;
mod cgroup;
mod destination;
mod dns;
mod egress;
mod landlock_layer;
mod local;
mod log;
mod memory;
mod net;
mod notify;
mod policy;
mod procfs;
mod report;
mod seccomp_layer;
mod series;
mod supervisor;

use capabilities::Check;
use cgroup::Delegation;
use destination::Destination;
use policy::{CgroupCfg, LandlockAbi, NetMode, Overrides, Policy, SeriesCfg};
use report::{At, Outcome, Ran, SetupError, Stage};
use std::collections::BTreeSet;
use std::ffi::{CString, OsString};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use std::sync::Arc;

const USAGE: &str = "\
usage: sbx run [OPTIONS] -- PROGRAM [ARGS...]
       sbx probe [OPTIONS]
       sbx policy [OPTIONS]
       sbx version

A policy file is required. Options override or extend it (flags win over the
environment variable shown):
  --policy FILE          policy file                          SBX_POLICY_FILE
  --ro PATH[:PATH]       grant read (repeatable)              SBX_FS_RO
  --rw PATH[:PATH]       grant read/write (repeatable)        SBX_FS_RW
  --rx PATH[:PATH]       grant read/execute (repeatable)      SBX_FS_RX
  --net MODE             none | egress | unrestricted         SBX_NET
  --egress RULE          allow egress, e.g. api.github.com:443,
                         10.0.0.0/8:5432, [2001:db8::/32]:443 (repeatable)
                                                              SBX_EGRESS (comma-separated)
  --timeout SECS|none    wall-clock limit (exit 124)          SBX_TIMEOUT
  --workdir DIR          working directory                    SBX_WORKDIR
  --no-subprocesses      threads only, no fork                SBX_SUBPROCESSES=false
  --env-pass NAME[:NAME] pass these variables (repeatable)    SBX_ENV_PASS
  --seccomp-action A     errno | kill                         SBX_SECCOMP_ACTION
  --quiet                only log warnings and errors         SBX_QUIET=true
  --report FILE          write the outcome as JSON (run)      SBX_REPORT_FILE
  --log FILE             append sbx's own lines to FILE       SBX_LOG_FILE
                         instead of stderr
  --series FILE          write the memory samples as JSON     SBX_SERIES_FILE
                         (run; needs [measure.series] on, whose
                         compression = \"gzip\" gzips the file)

Exit codes: the program's own, 124 on timeout, 125 for sbx errors,
127 if the program cannot be executed, 128+N if killed by signal N.
";

/// `git describe` of the commit sbx was built from; the Makefile and the
/// image build set it.
pub const VERSION: &str = match option_env!("SBX_VERSION") {
    Some(v) => v,
    None => concat!("unknown (Cargo.toml ", env!("CARGO_PKG_VERSION"), ")"),
};

fn main() {
    std::process::exit(match real_main() {
        Ok(code) => code,
        Err(errs) => {
            for e in errs {
                log::error(e);
            }
            125
        }
    });
}

fn real_main() -> Result<i32, Vec<String>> {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprint!("{USAGE}");
        return Ok(2);
    };
    let cmd = cmd
        .to_str()
        .ok_or_else(|| vec![format!("command {cmd:?} is not valid UTF-8")])?;
    match cmd {
        "help" | "-h" | "--help" => {
            print!("{USAGE}");
            Ok(0)
        }
        "version" | "--version" => {
            println!("sbx {VERSION}");
            Ok(0)
        }
        "run" | "probe" | "policy" => {
            let (flags, program) = parse_flags(rest, cmd == "run")?;
            let ov = Overrides::from_env()?.merge(flags);
            log::set_quiet(ov.quiet == Some(true));
            let out = Outputs::open(&ov, cmd)?;
            if cmd == "run" {
                return Ok(run_and_report(ov, program, &out));
            }
            let (p, warnings) = Policy::resolve(ov)?;
            for w in &warnings {
                log::warn(w);
            }
            if cmd == "probe" {
                return Ok(probe(&p, &out));
            }
            let toml = toml::to_string_pretty(&p).map_err(|e| vec![format!("serializing the policy: {e}")])?;
            print!("{toml}");
            Ok(0)
        }
        other => Err(vec![format!("unknown command {other:?}\n{USAGE}")]),
    }
}

/// Parse options (and, for `run`, the mandatory `-- PROGRAM ARGS...`).
fn parse_flags(args: &[OsString], run: bool) -> Result<(Overrides, Vec<OsString>), Vec<String>> {
    let mut o = Overrides::default();
    let mut seen = BTreeSet::new();
    let mut it = args.iter();
    let mut program = None;
    let usage = |e: String| vec![format!("{e}\n{USAGE}")];
    while let Some(a) = it.next() {
        let s = a
            .to_str()
            .ok_or_else(|| usage(format!("argument {a:?} is not valid UTF-8")))?;
        if s == "--" {
            if !run {
                return Err(usage("unexpected '--': only `sbx run` takes a program".into()));
            }
            program = Some(it.cloned().collect::<Vec<_>>());
            break;
        }
        if !s.starts_with("--") {
            return Err(usage(if run {
                format!("unexpected argument {s:?}: put -- before the program (sbx run [OPTIONS] -- PROGRAM [ARGS...])")
            } else {
                format!("unexpected argument {s:?}")
            }));
        }
        let (key, inline) = match s.split_once('=') {
            Some((k, v)) => (k, Some(v.to_string())),
            None => (s, None),
        };
        let repeatable = matches!(key, "--ro" | "--rw" | "--rx" | "--egress" | "--env-pass");
        if !repeatable && !seen.insert(key.to_string()) {
            return Err(usage(format!("{key} given more than once")));
        }
        let takes_value = !matches!(key, "--no-subprocesses" | "--quiet");
        let val = if takes_value {
            match inline {
                Some(v) => v,
                None => {
                    let v = it.next().ok_or_else(|| usage(format!("{key} needs a value")))?;
                    v.to_str()
                        .ok_or_else(|| usage(format!("value of {key} is not valid UTF-8")))?
                        .to_string()
                }
            }
        } else {
            if inline.is_some() {
                return Err(usage(format!("{key} takes no value")));
            }
            String::new()
        };
        let one = |r: Result<(), String>| r.map_err(|e| vec![e]);
        match key {
            "--policy" => o.policy_file = Some(PathBuf::from(val)),
            "--ro" => one(policy::split_paths(key, &val).map(|p| o.ro.extend(p)))?,
            "--rw" => one(policy::split_paths(key, &val).map(|p| o.rw.extend(p)))?,
            "--rx" => one(policy::split_paths(key, &val).map(|p| o.rx.extend(p)))?,
            "--net" => one(policy::parse_net(key, &val).map(|n| o.net = Some(n)))?,
            "--egress" => one(policy::parse_egress_rule(&val).map(|r| o.egress.push(r)))?,
            "--timeout" => one(policy::parse_timeout(key, &val).map(|t| o.timeout = Some(t)))?,
            "--workdir" => o.workdir = Some(PathBuf::from(val)),
            "--no-subprocesses" => o.subprocesses = Some(false),
            "--env-pass" => one(policy::split_names(key, &val).map(|n| o.env_pass.extend(n)))?,
            "--seccomp-action" => one(policy::parse_violation(key, &val).map(|v| o.on_violation = Some(v)))?,
            "--quiet" => o.quiet = Some(true),
            "--report" => o.report = Some(PathBuf::from(val)),
            "--log" => o.log = Some(PathBuf::from(val)),
            "--series" => o.series = Some(PathBuf::from(val)),
            _ => return Err(usage(format!("unknown option {key}"))),
        }
    }
    match (run, program) {
        (true, None) => Err(usage("run: missing `-- PROGRAM [ARGS...]`".into())),
        (true, Some(p)) if p.is_empty() => Err(usage("run: missing PROGRAM after --".into())),
        (_, p) => Ok((o, p.unwrap_or_default())),
    }
}

/// Where sbx's own output goes besides stdout: the report, the memory
/// series and the log file (opened now, so every later line lands there).
struct Outputs {
    report: Option<Destination>,
    series: Option<Destination>,
    log: Option<Destination>,
}

impl Outputs {
    fn open(ov: &Overrides, cmd: &str) -> Result<Outputs, Vec<String>> {
        let one = |e: String| vec![e];
        // `sbx policy` has no outcome to report.
        let report = match &ov.report {
            Some(path) if cmd != "policy" => Some(Destination::open("report", path).map_err(one)?),
            _ => None,
        };
        // Before anything else can fail, so a report found at the path
        // always comes from the last `sbx run` that got this far.
        if let (Some(r), "run") = (&report, cmd) {
            r.remove_stale().map_err(one)?;
        }
        let series = match &ov.series {
            Some(path) if cmd != "policy" => {
                // Before anything is removed: the log may be at the path.
                for (other, flag) in [(&ov.report, "--report"), (&ov.log, "--log")] {
                    if other.as_deref() == Some(path.as_path()) {
                        return Err(one(format!(
                            "series file {}: the same path as {flag}; give each its own file",
                            path.display()
                        )));
                    }
                }
                let d = Destination::open("series file", path).map_err(one)?;
                if cmd == "run" {
                    d.remove_stale().map_err(one)?;
                }
                Some(d)
            }
            _ => None,
        };
        let log = match &ov.log {
            Some(path) => {
                let d = Destination::open("log file", path).map_err(one)?;
                log::set_file(d.open_append().map_err(one)?).map_err(one)?;
                Some(d)
            }
            None => None,
        };
        Ok(Outputs { report, series, log })
    }
}

/// `sbx run`: every outcome after this point, setup failures included,
/// ends up in the report. The series is written first, so the report can
/// say if that failed.
fn run_and_report(ov: Overrides, cmd: Vec<OsString>, out: &Outputs) -> i32 {
    let mut outcome = match run(ov, cmd, out) {
        Ok(ran) => Outcome::Ran(Box::new(ran)),
        Err(e) => {
            for m in &e.errors {
                log::error(m);
            }
            Outcome::SetupFailed(e)
        }
    };
    if let (Some(d), Outcome::Ran(ran)) = (&out.series, &mut outcome) {
        if let Some(s) = &ran.series {
            if let Err(e) = d.write_atomic_with(|w| report::series_file(w, VERSION, s)) {
                let e = format!("writing the series: {e}");
                log::error(&e);
                ran.exit_code = 125;
                ran.supervisor_error.get_or_insert(e);
            }
        }
    }
    if let Some(r) = &out.report {
        if let Err(e) = outcome.to_json(VERSION).and_then(|j| r.write_atomic(&j)) {
            log::error(format!("writing the report: {e}"));
            return 125;
        }
    }
    outcome.exit_code()
}

fn run(ov: Overrides, cmd: Vec<OsString>, out: &Outputs) -> Result<Ran, SetupError> {
    // Before anything changes, so a SIGTERM cannot stop sbx half-way.
    let sig = supervisor::block_signals().at(Stage::Launch)?;
    let (p, warnings) = Policy::resolve(ov).at(Stage::Policy)?;
    for w in &warnings {
        log::warn(w);
    }
    if let Some(r) = &out.report {
        r.check_sandbox_access("report", &p).at(Stage::Report)?;
    }
    if let Some(l) = &out.log {
        l.check_sandbox_access("log file", &p).at(Stage::Log)?;
    }
    if let Some(s) = &out.series {
        series_on(&p, s)
            .and_then(|_| s.check_sandbox_access("series file", &p))
            .at(Stage::Series)?;
    }
    let envp = build_env(&p).at(Stage::Env)?;
    let exe = resolve_program(&cmd[0], &envp).at(Stage::Program)?;
    capabilities::require(&p).at(Stage::Capabilities)?;
    // Held until sbx exits.
    let _slot = supervisor::claim_sandbox_slot().at(Stage::Slot)?;

    // Without Landlock nothing stops an IP socket inherited on stdio from
    // connecting in mode none either.
    if p.network.mode == NetMode::Egress || (p.network.mode == NetMode::None && p.landlock.abi == LandlockAbi::Off) {
        check_stdio().at(Stage::Stdio)?;
    }
    let mut svc = supervisor::Services {
        egress: None,
        dns: None,
    };
    // Puts /etc/resolv.conf back when run() returns, after the sandbox is gone.
    let mut _resolv_conf = None;
    if p.network.mode == NetMode::Egress {
        let egress = Arc::new(egress::Egress::new(&p).at(Stage::Dns)?);
        log::info(egress.summary());
        if let Some(d) = &p.network.dns {
            _resolv_conf = dns::setup_resolv_conf(d).at(Stage::Dns)?;
            let listener = dns::bind(d).at(Stage::Dns)?;
            svc.dns = Some((listener, d.clone()));
        }
        svc.egress = Some(egress);
    }
    // Undone when run() returns early; finish() below otherwise.
    let cg = Delegation::setup(p.cgroup).at(Stage::Cgroup)?;
    // Everything that can fail on bad config happens here, before fork.
    let ll = landlock_layer::prepare(&p).at(Stage::Landlock)?;
    let sc = seccomp_layer::build(&p).at(Stage::Seccomp)?;
    log::info(&ll.summary);
    log::info(&sc.summary);

    let cstr = |b: Vec<u8>, what: &str| CString::new(b).map_err(|_| format!("{what} contains a NUL byte"));
    let launch = supervisor::Launch {
        exe: cstr(exe.into_os_string().into_vec(), "program path").at(Stage::Program)?,
        argv: cmd
            .into_iter()
            .map(|a| cstr(a.into_vec(), "an argument"))
            .collect::<Result<_, _>>()
            .at(Stage::Program)?,
        envp: envp
            .into_iter()
            .map(|(k, v)| cstr(format!("{k}={v}").into_bytes(), "an environment variable"))
            .collect::<Result<_, _>>()
            .at(Stage::Env)?,
        landlock: ll.ruleset,
        seccomp: sc,
        cgroup_procs: cg.as_ref().map(Delegation::procs_fd),
    };
    let series = out.series.as_ref().and_then(|_| {
        let cgroup = match cg {
            Some(_) => series::CgroupColumns::Present,
            None => series::CgroupColumns::Absent,
        };
        series::SeriesSpec::new(&p.measure, cgroup)
    });
    // The tmpfs mounts' baselines, before the program can write to them.
    let sampler = memory::Sampler::new(&p.measure, p.process.uid, series).at(Stage::Launch)?;
    let mut ran = supervisor::run(&p, launch, svc, &sig, cg.as_ref(), sampler)?;
    if let Some(c) = cg {
        let (stats, errs) = c.finish();
        for e in errs {
            log::error(e);
        }
        if let Some(s) = stats.as_ref().filter(|s| s.oom_kills > 0) {
            log::error(format!(
                "the OOM killer killed {} process(es) in the sandbox (cgroup.memory_mb = {})",
                s.oom_kills,
                limit_text(s.memory_mb)
            ));
        }
        ran.cgroup = stats;
    }
    Ok(ran)
}

/// `--series` needs a series to write.
fn series_on(p: &Policy, d: &Destination) -> Result<(), String> {
    match p.measure.series() {
        SeriesCfg::On { .. } => Ok(()),
        SeriesCfg::Off => Err(format!(
            "series file {}: [measure.series] mode is \"off\", so there is no series to write; set it to \"on\" \
             (with [measure] memory_sample_ms above 0) or drop --series",
            d.path().display()
        )),
    }
}

fn limit_text(l: policy::Limit) -> String {
    match l {
        policy::Limit::Value(n) => n.to_string(),
        policy::Limit::Unlimited => "unlimited".into(),
    }
}

/// The sandbox environment: exactly env.set plus the env.pass variables,
/// each of which must be set.
fn build_env(p: &Policy) -> Result<Vec<(String, String)>, String> {
    let mut env: std::collections::BTreeMap<String, String> = Default::default();
    for k in &p.env.pass {
        match std::env::var_os(k) {
            None => return Err(format!("env.pass lists {k}, but it is not set in sbx's environment")),
            Some(v) => {
                let v = v
                    .into_string()
                    .map_err(|_| format!("environment variable {k} is not valid UTF-8"))?;
                env.insert(k.clone(), v);
            }
        }
    }
    for (k, v) in &p.env.set {
        env.insert(k.clone(), v.clone());
    }
    Ok(env.into_iter().collect())
}

/// PROGRAM is used as given if it contains a '/'; otherwise it is looked up
/// in the sandbox's PATH, which must then be set and contain absolute
/// directories only.
fn resolve_program(prog: &OsString, envp: &[(String, String)]) -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;
    let p = PathBuf::from(prog);
    if prog.as_encoded_bytes().contains(&b'/') {
        return Ok(p);
    }
    let path = envp
        .iter()
        .find_map(|(k, v)| (k == "PATH").then_some(v.as_str()))
        .ok_or_else(|| {
            format!(
                "{}: the program has no '/' and the sandbox environment sets no PATH",
                p.display()
            )
        })?;
    for dir in path.split(':') {
        if dir.is_empty() || !dir.starts_with('/') {
            return Err(format!(
                "sandbox PATH {path:?} contains {dir:?}; only absolute directories are allowed"
            ));
        }
        let cand = PathBuf::from(dir).join(&p);
        match std::fs::metadata(&cand) {
            Ok(m) if m.is_file() && m.permissions().mode() & 0o111 != 0 => {
                log::info(format!(
                    "{} resolved to {} via the sandbox PATH",
                    p.display(),
                    cand.display()
                ));
                return Ok(cand);
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("looking up {}: {}: {e}", p.display(), cand.display())),
        }
    }
    Err(format!("{}: not found in the sandbox PATH ({path})", p.display()))
}

/// An inherited IP socket on stdio would bypass the egress filter (and,
/// without Landlock, mode none).
fn check_stdio() -> Result<(), String> {
    for fd in 0..3 {
        // SAFETY: fds 0-2 are only inspected, never closed, and outlive this call.
        let b = unsafe { BorrowedFd::borrow_raw(fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: st is valid output storage.
        if unsafe { libc::fstat(b.as_raw_fd(), &mut st) } != 0 {
            if log::errno() == libc::EBADF {
                continue;
            }
            return Err(log::os_err(format!("fstat(fd {fd})")));
        }
        if st.st_mode & libc::S_IFMT != libc::S_IFSOCK {
            continue;
        }
        let mut dom: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: dom/len are valid for the call.
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_DOMAIN,
                &mut dom as *mut _ as *mut libc::c_void,
                &mut len,
            )
        } != 0
        {
            return Err(log::os_err(format!("getsockopt(fd {fd}, SO_DOMAIN)")));
        }
        if dom == libc::AF_INET || dom == libc::AF_INET6 {
            return Err(format!(
                "fd {fd} is an IP socket; the program would inherit it and bypass network filtering \
                 (give sbx pipes, files or UNIX sockets as stdio)"
            ));
        }
    }
    Ok(())
}

fn probe(p: &Policy, out: &Outputs) -> i32 {
    let mut checks = capabilities::check(p);
    if p.cgroup != CgroupCfg::Off {
        checks.push(Check {
            name: "cgroup delegation",
            outcome: cgroup::trial(p.cgroup),
        });
    }
    if let Some(r) = &out.report {
        checks.push(Check {
            name: "report file",
            outcome: r.check_sandbox_access("report", p).and_then(|_| r.trial()),
        });
    }
    if let Some(s) = &out.series {
        checks.push(Check {
            name: "series file",
            outcome: series_on(p, s)
                .and_then(|_| s.check_sandbox_access("series file", p))
                .and_then(|_| s.trial()),
        });
    }
    if let Some(l) = &out.log {
        checks.push(Check {
            name: "log file",
            outcome: l
                .check_sandbox_access("log file", p)
                .map(|_| format!("sbx appends to {}", l.path().display())),
        });
    }
    let mut ok = true;
    for c in &checks {
        match &c.outcome {
            Ok(m) => println!("ok       {:<32} {m}", c.name),
            Err(e) => {
                ok = false;
                println!("MISSING  {:<32} {e}", c.name);
            }
        }
    }
    let landlock_on = p.landlock.abi != LandlockAbi::Off;
    if let (true, landlock_layer::Probe::Available(v)) = (landlock_on, landlock_layer::probe()) {
        let f = |min: u8, what: &str| {
            println!(
                "         landlock v{min}+ {:<4} {what}",
                if v >= min { "yes" } else { "no" }
            )
        };
        f(1, "filesystem rules");
        f(3, "truncate control");
        f(4, "TCP bind/connect rules (network.mode none/egress)");
        f(5, "device ioctl control");
        f(6, "signal + abstract UNIX socket scoping");
        f(9, "pathname UNIX socket connect control");
    }
    println!(
        "verdict  {}",
        if ok {
            "OK: this policy can be enforced here"
        } else {
            "NOT OK: see MISSING above"
        }
    );
    if ok {
        0
    } else {
        1
    }
}
