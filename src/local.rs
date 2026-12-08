//! Calls that stay on this host, in egress mode without Landlock: `bind`,
//! `listen`, and `connect` on UNIX sockets.
//!
//! Without Landlock nothing would stop a racing thread from swapping a TCP
//! socket onto the descriptor, or rewriting the address in its memory,
//! between sbx's check and the kernel's call. So sbx never lets the kernel
//! continue these calls: it carries each one out itself, on its own
//! reference to the socket (pidfd_getfd) and with its own copy of the
//! address, as it does for an IP connect. See egress.rs for the IO.
//!
//! This module decides, from the socket's kind (read from sbx's reference,
//! never from the caller's address), the address bytes and what the sandbox
//! bound so far, whether sbx carries a call out or refuses it.
//!
//! * A TCP bind is carried out for a loopback address only (127.0.0.0/8,
//!   ::1, IPv4-mapped included), with `network.bind_tcp = "loopback"`.
//! * `listen` on TCP needs a socket sbx itself bound to a loopback address:
//!   such a bind locks the address (SOCK_BINDADDR_LOCK), so `listen` can
//!   never bind the wildcard. A socket that `connect` bound has no lock, and
//!   a racing `shutdown` could reset its address to the wildcard between
//!   sbx's check and its `listen`.
//! * A UNIX connect to an abstract name needs a name the sandbox bound.

use crate::log;
use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The family of an IP socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

/// A socket as sbx reads it from its own reference: `SO_DOMAIN`, `SO_TYPE`
/// and `SO_PROTOCOL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sock {
    /// SOCK_STREAM with IPPROTO_TCP.
    Tcp(IpFamily),
    /// Any other IP socket. seccomp refuses to create them in egress mode.
    OtherIp,
    /// AF_UNIX, of any type.
    Unix,
    /// Any other domain (netlink), by number.
    Other(i32),
}

impl Sock {
    pub fn of(domain: i32, ty: i32, protocol: i32) -> Sock {
        let tcp = ty == libc::SOCK_STREAM && protocol == libc::IPPROTO_TCP;
        match domain {
            libc::AF_INET if tcp => Sock::Tcp(IpFamily::V4),
            libc::AF_INET6 if tcp => Sock::Tcp(IpFamily::V6),
            libc::AF_INET | libc::AF_INET6 => Sock::OtherIp,
            libc::AF_UNIX => Sock::Unix,
            d => Sock::Other(d),
        }
    }

    /// For the log: "a TCP socket", "a UNIX socket".
    pub fn noun(self) -> &'static str {
        match self {
            Sock::Tcp(_) => "a TCP socket",
            Sock::OtherIp => "an IP socket other than TCP",
            Sock::Unix => "a UNIX socket",
            Sock::Other(_) => "a socket of another family",
        }
    }
}

/// What `network.bind_tcp` allows without Landlock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpBinds {
    /// `bind_tcp = []`: no TCP binds.
    None,
    /// `bind_tcp = "loopback"`: loopback addresses, any port.
    Loopback,
}

/// offsetof(struct sockaddr_un, sun_path).
const SUN_PATH: usize = 2;
/// sizeof(struct sockaddr_un).
const SOCKADDR_UN: usize = 110;

/// A UNIX socket address, as the kernel reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnixAddr {
    /// `sun_path` starts with a byte other than NUL: a file. The path is the
    /// bytes up to the first NUL.
    Path(Vec<u8>),
    /// `sun_path` starts with NUL: the name is every byte after it, up to the
    /// address length, NULs included.
    Abstract(Vec<u8>),
    /// A bind with `sun_family` alone: the kernel picks an abstract name.
    Autobind,
    /// A connect with AF_UNSPEC: a datagram socket's disconnect.
    Unspec,
}

fn family(b: &[u8]) -> i32 {
    i32::from(u16::from_ne_bytes([b[0], b[1]]))
}

/// unix_validate_addr(), then the first byte of `sun_path` picks the kind.
fn unix_named(b: &[u8]) -> Result<UnixAddr, i32> {
    if b.len() <= SUN_PATH || b.len() > SOCKADDR_UN || family(b) != libc::AF_UNIX {
        return Err(libc::EINVAL);
    }
    let path = &b[SUN_PATH..];
    Ok(match path[0] {
        0 => UnixAddr::Abstract(path[1..].to_vec()),
        _ => UnixAddr::Path(path.iter().take_while(|&&c| c != 0).copied().collect()),
    })
}

/// The address of a UNIX bind, as unix_bind() reads it.
pub fn parse_unix_bind(b: &[u8]) -> Result<UnixAddr, i32> {
    if b.len() == SUN_PATH && family(b) == libc::AF_UNIX {
        return Ok(UnixAddr::Autobind);
    }
    unix_named(b)
}

/// The address of a UNIX connect, as unix_stream_connect() and
/// unix_dgram_connect() read it. AF_UNSPEC disconnects a datagram socket;
/// a stream socket refuses it with EINVAL, which the kernel returns when sbx
/// carries the call out.
pub fn parse_unix_connect(b: &[u8]) -> Result<UnixAddr, i32> {
    if b.len() < SUN_PATH {
        return Err(libc::EINVAL);
    }
    if family(b) == libc::AF_UNSPEC {
        return Ok(UnixAddr::Unspec);
    }
    unix_named(b)
}

/// The address a TCP bind names, as inet_bind() and inet6_bind() read it:
/// an AF_INET socket takes AF_UNSPEC with INADDR_ANY as the wildcard, and an
/// IPv4-mapped address on an AF_INET6 socket binds that IPv4 address.
pub fn parse_ip_bind(fam: IpFamily, b: &[u8]) -> Result<(IpAddr, u16), i32> {
    match fam {
        IpFamily::V4 => {
            if b.len() < std::mem::size_of::<libc::sockaddr_in>() {
                return Err(libc::EINVAL);
            }
            let port = u16::from_be_bytes([b[2], b[3]]);
            let ip = Ipv4Addr::new(b[4], b[5], b[6], b[7]);
            match family(b) {
                libc::AF_INET => Ok((IpAddr::V4(ip), port)),
                libc::AF_UNSPEC if ip.is_unspecified() => Ok((IpAddr::V4(ip), port)),
                _ => Err(libc::EAFNOSUPPORT),
            }
        }
        IpFamily::V6 => {
            // SIN6_LEN_RFC2133: sockaddr_in6 without sin6_scope_id.
            if b.len() < 24 {
                return Err(libc::EINVAL);
            }
            if family(b) != libc::AF_INET6 {
                return Err(libc::EAFNOSUPPORT);
            }
            let port = u16::from_be_bytes([b[2], b[3]]);
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&b[8..24]);
            Ok((effective(IpAddr::V6(Ipv6Addr::from(octets))), port))
        }
    }
}

/// IPv4-mapped IPv6 addresses as IPv4: the address packets actually use.
pub fn effective(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// A call's address, for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Addr {
    Ip(IpAddr, u16),
    Unix(UnixAddr),
}

impl fmt::Display for Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Addr::Ip(ip, port) => write!(f, "{}", std::net::SocketAddr::new(*ip, *port)),
            Addr::Unix(UnixAddr::Path(p)) => write!(f, "UNIX path {}", log::untrusted_bytes(p)),
            Addr::Unix(UnixAddr::Abstract(n)) => write!(f, "abstract UNIX name @{}", log::untrusted_bytes(n)),
            Addr::Unix(UnixAddr::Autobind) => write!(f, "an abstract UNIX name of the kernel's choice"),
            Addr::Unix(UnixAddr::Unspec) => write!(f, "AF_UNSPEC"),
        }
    }
}

/// Why sbx refuses a call: the reason it logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Wildcard,
    NotLoopback,
    NoTcpBinds,
    NotBoundBySbx,
    AbstractNotOwn,
    OtherIp,
    Family(i32),
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Wildcard => write!(
                f,
                "the wildcard address would accept connections from outside the sandbox; bind a loopback address"
            ),
            Refusal::NotLoopback => write!(
                f,
                "TCP binds are limited to loopback addresses (network.bind_tcp = \"loopback\")"
            ),
            Refusal::NoTcpBinds => write!(f, "network.bind_tcp = [] allows no TCP binds"),
            Refusal::NotBoundBySbx => write!(
                f,
                "listen() needs a TCP socket bound to a loopback address first; on any other, listen() could \
                 bind the wildcard address"
            ),
            Refusal::AbstractNotOwn => write!(f, "the sandbox did not bind this abstract name"),
            Refusal::OtherIp => write!(f, "an IP socket other than TCP"),
            Refusal::Family(d) => write!(
                f,
                "bind, listen and connect on address family {d} are denied in egress mode without Landlock"
            ),
        }
    }
}

/// What sbx does with a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// sbx makes the call on its reference, with its copy of the address.
    CarryOut,
    /// A denial: logged, counted, and failed with EACCES (or the process killed).
    Refuse(Refusal),
    /// A malformed address: the errno the kernel would return. Not a denial.
    Fail(i32),
}

/// A verdict and the address it is about, if sbx parsed one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub verdict: Verdict,
    pub addr: Option<Addr>,
}

impl Decision {
    fn refuse(r: Refusal, addr: Option<Addr>) -> Self {
        Decision {
            verdict: Verdict::Refuse(r),
            addr,
        }
    }

    fn fail(errno: i32) -> Self {
        Decision {
            verdict: Verdict::Fail(errno),
            addr: None,
        }
    }

    fn carry_out(addr: Addr) -> Self {
        Decision {
            verdict: Verdict::CarryOut,
            addr: Some(addr),
        }
    }
}

/// What the sandbox bound, for the rest of the run.
#[derive(Debug, Default)]
pub struct Own {
    /// SO_COOKIE of each TCP socket sbx bound to a loopback address.
    bound: BTreeSet<u64>,
    /// Address and port of each TCP socket the sandbox listens on (IPv4-mapped as IPv4).
    listeners: BTreeSet<(IpAddr, u16)>,
    /// Abstract names the sandbox bound: the bytes after the leading NUL.
    names: BTreeSet<Vec<u8>>,
}

impl Own {
    /// After a TCP bind sbx carried out.
    pub fn bound(&mut self, cookie: u64) {
        self.bound.insert(cookie);
    }

    /// After a `listen` sbx carried out on a TCP socket, with its address
    /// read back. Only loopback addresses are kept.
    pub fn listening(&mut self, ip: IpAddr, port: u16) -> bool {
        let ip = effective(ip);
        if !ip.is_loopback() || port == 0 {
            return false;
        }
        self.listeners.insert((ip, port));
        true
    }

    /// After a UNIX bind sbx carried out, with the name read back.
    pub fn named(&mut self, name: Vec<u8>) {
        self.names.insert(name);
    }

    /// Whether a TCP connect to `ip`:`port` reaches one of the sandbox's own listeners.
    pub fn listener(&self, ip: IpAddr, port: u16) -> bool {
        let ip = effective(ip);
        ip.is_loopback() && self.listeners.contains(&(ip, port))
    }
}

/// A bind: `addr` is sbx's copy of the caller's address.
pub fn bind(sock: Sock, addr: &[u8], tcp: TcpBinds) -> Decision {
    match sock {
        Sock::Unix => match parse_unix_bind(addr) {
            Ok(a) => Decision::carry_out(Addr::Unix(a)),
            Err(e) => Decision::fail(e),
        },
        Sock::Tcp(fam) => {
            let (ip, port) = match parse_ip_bind(fam, addr) {
                Ok(t) => t,
                Err(e) => return Decision::fail(e),
            };
            let a = Addr::Ip(ip, port);
            match tcp {
                TcpBinds::None => Decision::refuse(Refusal::NoTcpBinds, Some(a)),
                TcpBinds::Loopback if ip.is_unspecified() => Decision::refuse(Refusal::Wildcard, Some(a)),
                TcpBinds::Loopback if ip.is_loopback() => Decision::carry_out(a),
                TcpBinds::Loopback => Decision::refuse(Refusal::NotLoopback, Some(a)),
            }
        }
        Sock::OtherIp => Decision::refuse(Refusal::OtherIp, None),
        Sock::Other(d) => Decision::refuse(Refusal::Family(d), None),
    }
}

/// A listen on the socket whose SO_COOKIE is `cookie`.
pub fn listen(sock: Sock, cookie: u64, own: &Own) -> Verdict {
    match sock {
        Sock::Unix => Verdict::CarryOut,
        Sock::Tcp(_) if own.bound.contains(&cookie) => Verdict::CarryOut,
        Sock::Tcp(_) => Verdict::Refuse(Refusal::NotBoundBySbx),
        Sock::OtherIp => Verdict::Refuse(Refusal::OtherIp),
        Sock::Other(d) => Verdict::Refuse(Refusal::Family(d)),
    }
}

/// A connect on a UNIX socket: `addr` is sbx's copy of the caller's address.
pub fn connect_unix(addr: &[u8], own: &Own) -> Decision {
    match parse_unix_connect(addr) {
        Err(e) => Decision::fail(e),
        Ok(UnixAddr::Abstract(n)) if !own.names.contains(&n) => {
            Decision::refuse(Refusal::AbstractNotOwn, Some(Addr::Unix(UnixAddr::Abstract(n))))
        }
        Ok(a) => Decision::carry_out(Addr::Unix(a)),
    }
}

/// The abstract name in an address that getsockname() returned, if any.
pub fn abstract_name(b: &[u8]) -> Option<Vec<u8>> {
    match unix_named(b) {
        Ok(UnixAddr::Abstract(n)) => Some(n),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn sockaddr_un(path: &[u8]) -> Vec<u8> {
        let mut b = (libc::AF_UNIX as u16).to_ne_bytes().to_vec();
        b.extend_from_slice(path);
        b
    }

    fn sockaddr_ip(ip: IpAddr, port: u16) -> Vec<u8> {
        match ip {
            IpAddr::V4(v4) => {
                let mut b = (libc::AF_INET as u16).to_ne_bytes().to_vec();
                b.extend_from_slice(&port.to_be_bytes());
                b.extend_from_slice(&v4.octets());
                b.extend_from_slice(&[0; 8]);
                b
            }
            IpAddr::V6(v6) => {
                let mut b = (libc::AF_INET6 as u16).to_ne_bytes().to_vec();
                b.extend_from_slice(&port.to_be_bytes());
                b.extend_from_slice(&[0; 4]);
                b.extend_from_slice(&v6.octets());
                b.extend_from_slice(&[0; 4]);
                b
            }
        }
    }

    /// What the kernel does with a sockaddr, written from the kernel's code
    /// (af_unix.c, af_inet.c, af_inet6.c) rather than from the parsers above.
    #[derive(Debug, PartialEq, Eq)]
    enum Kernel {
        /// The kernel would refuse the address with this errno.
        Invalid(i32),
        /// It would bind or connect this IP address (once mapped).
        Ip(IpAddr),
        Path,
        /// It would use the abstract name: sun_path[1..len].
        Abstract(Vec<u8>),
        Autobind,
        Disconnect,
    }

    fn kernel_unix(b: &[u8], bind: bool) -> Kernel {
        let fam = |b: &[u8]| u16::from_ne_bytes([b[0], b[1]]) as i32;
        if bind && b.len() == 2 && fam(b) == libc::AF_UNIX {
            return Kernel::Autobind;
        }
        if !bind && b.len() >= 2 && fam(b) == libc::AF_UNSPEC {
            return Kernel::Disconnect;
        }
        if b.len() <= 2 || b.len() > 110 || fam(b) != libc::AF_UNIX {
            return Kernel::Invalid(libc::EINVAL);
        }
        if b[2] == 0 {
            Kernel::Abstract(b[3..].to_vec())
        } else {
            Kernel::Path
        }
    }

    fn kernel_ip_bind(fam: IpFamily, b: &[u8]) -> Kernel {
        let f = |b: &[u8]| u16::from_ne_bytes([b[0], b[1]]) as i32;
        match fam {
            IpFamily::V4 if b.len() < 16 => Kernel::Invalid(libc::EINVAL),
            IpFamily::V4 => {
                let ip = Ipv4Addr::new(b[4], b[5], b[6], b[7]);
                if f(b) == libc::AF_INET || (f(b) == libc::AF_UNSPEC && u32::from(ip) == 0) {
                    Kernel::Ip(IpAddr::V4(ip))
                } else {
                    Kernel::Invalid(libc::EAFNOSUPPORT)
                }
            }
            IpFamily::V6 if b.len() < 24 => Kernel::Invalid(libc::EINVAL),
            IpFamily::V6 if f(b) != libc::AF_INET6 => Kernel::Invalid(libc::EAFNOSUPPORT),
            IpFamily::V6 => {
                let a = Ipv6Addr::from(<[u8; 16]>::try_from(&b[8..24]).unwrap());
                Kernel::Ip(match a.to_ipv4_mapped() {
                    Some(v4) => IpAddr::V4(v4),
                    None => IpAddr::V6(a),
                })
            }
        }
    }

    fn any_ip() -> impl Strategy<Value = IpAddr> {
        prop_oneof![
            Just(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            Just(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            Just(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            Just(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            Just("::ffff:127.0.0.1".parse().unwrap()),
            Just("::ffff:0.0.0.0".parse().unwrap()),
            Just("::127.0.0.1".parse().unwrap()),
            Just("169.254.169.254".parse().unwrap()),
            any::<[u8; 4]>().prop_map(|o| IpAddr::V4(o.into())),
            any::<u8>().prop_map(|o| IpAddr::V4(Ipv4Addr::new(127, o, 0, 1))),
            any::<[u8; 16]>().prop_map(|o| IpAddr::V6(o.into())),
        ]
    }

    /// Addresses for every family, well formed or not, and any bytes.
    fn any_sockaddr() -> impl Strategy<Value = Vec<u8>> {
        let fams = prop::sample::select(vec![
            libc::AF_UNSPEC as u16,
            libc::AF_UNIX as u16,
            libc::AF_INET as u16,
            libc::AF_INET6 as u16,
            libc::AF_NETLINK as u16,
            0xffff,
        ]);
        prop_oneof![
            (any_ip(), any::<u16>()).prop_map(|(ip, port)| sockaddr_ip(ip, port)),
            (fams, prop::collection::vec(any::<u8>(), 0..120)).prop_map(|(f, rest)| {
                let mut b = f.to_ne_bytes().to_vec();
                b.extend(rest);
                b
            }),
            prop::collection::vec(prop_oneof![Just(0u8), any::<u8>()], 0..112).prop_map(|p| sockaddr_un(&p)),
            prop::collection::vec(any::<u8>(), 0..130),
        ]
    }

    fn any_sock() -> impl Strategy<Value = Sock> {
        prop_oneof![
            Just(Sock::Tcp(IpFamily::V4)),
            Just(Sock::Tcp(IpFamily::V6)),
            Just(Sock::OtherIp),
            Just(Sock::Unix),
            Just(Sock::Other(libc::AF_NETLINK)),
        ]
    }

    fn any_names() -> impl Strategy<Value = Vec<Vec<u8>>> {
        prop::collection::vec(prop::collection::vec(any::<u8>(), 0..8), 0..4)
    }

    fn own_with(names: &[Vec<u8>]) -> Own {
        let mut own = Own::default();
        for n in names {
            own.named(n.clone());
        }
        own
    }

    proptest! {
        #[test]
        fn a_bind_is_carried_out_only_on_a_tcp_socket_for_loopback_or_on_a_unix_socket(
            sock in any_sock(),
            addr in any_sockaddr(),
            tcp in prop_oneof![Just(TcpBinds::None), Just(TcpBinds::Loopback)],
        ) {
            let d = bind(sock, &addr, tcp);
            match (sock, d.verdict) {
                (Sock::Tcp(fam), Verdict::CarryOut) => {
                    prop_assert_eq!(tcp, TcpBinds::Loopback);
                    match kernel_ip_bind(fam, &addr) {
                        Kernel::Ip(ip) => prop_assert!(ip.is_loopback(), "{} carried out", ip),
                        k => prop_assert!(false, "carried out {:?}", k),
                    }
                }
                (Sock::Unix, Verdict::CarryOut) => {
                    prop_assert!(!matches!(kernel_unix(&addr, true), Kernel::Invalid(_)));
                }
                (Sock::OtherIp | Sock::Other(_), v) => prop_assert!(matches!(v, Verdict::Refuse(_)), "{:?}", v),
                (_, Verdict::Fail(e)) => {
                    let k = match sock {
                        Sock::Tcp(fam) => kernel_ip_bind(fam, &addr),
                        _ => kernel_unix(&addr, true),
                    };
                    prop_assert_eq!(k, Kernel::Invalid(e));
                }
                (Sock::Tcp(fam), Verdict::Refuse(r)) => match (tcp, kernel_ip_bind(fam, &addr)) {
                    (TcpBinds::None, Kernel::Ip(_)) => prop_assert_eq!(r, Refusal::NoTcpBinds),
                    (TcpBinds::Loopback, Kernel::Ip(ip)) if ip.is_unspecified() => prop_assert_eq!(r, Refusal::Wildcard),
                    (TcpBinds::Loopback, Kernel::Ip(ip)) => {
                        prop_assert!(!ip.is_loopback());
                        prop_assert_eq!(r, Refusal::NotLoopback);
                    }
                    (_, k) => prop_assert!(false, "refused {:?} as {:?}", k, r),
                },
                (Sock::Unix, Verdict::Refuse(r)) => prop_assert!(false, "a UNIX bind was refused: {:?}", r),
            }
        }

        #[test]
        fn a_loopback_tcp_bind_is_carried_out_on_any_port(
            ip in prop_oneof![
                any::<[u8; 3]>().prop_map(|[a, b, c]| IpAddr::V4(Ipv4Addr::new(127, a, b, c))),
                Just(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            ],
            port in any::<u16>(),
        ) {
            let fam = if ip.is_ipv4() { IpFamily::V4 } else { IpFamily::V6 };
            let d = bind(Sock::Tcp(fam), &sockaddr_ip(ip, port), TcpBinds::Loopback);
            prop_assert_eq!(d.verdict, Verdict::CarryOut);
            prop_assert_eq!(d.addr, Some(Addr::Ip(ip, port)));
        }

        #[test]
        fn a_unix_connect_to_an_abstract_name_is_carried_out_exactly_when_the_sandbox_bound_it(
            names in any_names(),
            addr in prop_oneof![
                any_sockaddr(),
                (any_names(), any::<prop::sample::Index>()).prop_map(|(n, i)| {
                    let mut p = vec![0u8];
                    if !n.is_empty() { p.extend(i.get(&n)) }
                    sockaddr_un(&p)
                }),
            ],
            pick in any::<Option<prop::sample::Index>>(),
        ) {
            // Sometimes connect to a name the sandbox did bind.
            let addr = match pick {
                Some(i) if !names.is_empty() => {
                    let mut p = vec![0u8];
                    p.extend(i.get(&names));
                    sockaddr_un(&p)
                }
                _ => addr,
            };
            let own = own_with(&names);
            let d = connect_unix(&addr, &own);
            match (kernel_unix(&addr, false), d.verdict) {
                (Kernel::Invalid(e), v) => prop_assert_eq!(v, Verdict::Fail(e)),
                (Kernel::Abstract(n), v) if names.contains(&n) => prop_assert_eq!(v, Verdict::CarryOut),
                (Kernel::Abstract(_), v) => prop_assert_eq!(v, Verdict::Refuse(Refusal::AbstractNotOwn)),
                (Kernel::Path | Kernel::Disconnect, v) => prop_assert_eq!(v, Verdict::CarryOut),
                (k, v) => prop_assert!(false, "{:?} -> {:?}", k, v),
            }
        }

        #[test]
        fn listen_is_carried_out_on_unix_sockets_and_on_tcp_sockets_sbx_bound(
            sock in any_sock(),
            bound in prop::collection::btree_set(any::<u64>(), 0..4),
            cookie in any::<u64>(),
            reuse in any::<Option<prop::sample::Index>>(),
        ) {
            let cookie = match reuse {
                Some(i) if !bound.is_empty() => bound.iter().nth(i.index(bound.len())).copied().unwrap_or(cookie),
                _ => cookie,
            };
            let mut own = Own::default();
            for &c in &bound {
                own.bound(c);
            }
            let v = listen(sock, cookie, &own);
            let want = match sock {
                Sock::Unix => Verdict::CarryOut,
                Sock::Tcp(_) if bound.contains(&cookie) => Verdict::CarryOut,
                Sock::Tcp(_) => Verdict::Refuse(Refusal::NotBoundBySbx),
                Sock::OtherIp => Verdict::Refuse(Refusal::OtherIp),
                Sock::Other(d) => Verdict::Refuse(Refusal::Family(d)),
            };
            prop_assert_eq!(v, want);
        }

        #[test]
        fn an_own_listener_admits_its_exact_loopback_address_and_port(
            listening in prop::collection::vec((any_ip(), any::<u16>()), 0..4),
            ip in any_ip(),
            port in any::<u16>(),
        ) {
            let mut own = Own::default();
            for &(i, p) in &listening {
                own.listening(i, p);
            }
            let kept = |i: IpAddr, p: u16| effective(i).is_loopback() && p != 0;
            let want = effective(ip).is_loopback()
                && listening.iter().any(|&(i, p)| kept(i, p) && effective(i) == effective(ip) && p == port);
            prop_assert_eq!(own.listener(ip, port), want);
        }
    }

    #[test]
    fn unix_addresses() {
        assert_eq!(parse_unix_bind(&sockaddr_un(b"")), Ok(UnixAddr::Autobind));
        assert_eq!(parse_unix_connect(&sockaddr_un(b"")), Err(libc::EINVAL));
        assert_eq!(
            parse_unix_bind(&sockaddr_un(b"a.sock\0junk")),
            Ok(UnixAddr::Path(b"a.sock".to_vec()))
        );
        assert_eq!(
            parse_unix_connect(&sockaddr_un(b"\0name\0x")),
            Ok(UnixAddr::Abstract(b"name\0x".to_vec()))
        );
        assert_eq!(
            parse_unix_connect(&(libc::AF_UNSPEC as u16).to_ne_bytes()),
            Ok(UnixAddr::Unspec)
        );
        assert_eq!(parse_unix_bind(&sockaddr_un(&[b'a'; 109])), Err(libc::EINVAL));
        assert_eq!(abstract_name(&sockaddr_un(b"\0abcde")), Some(b"abcde".to_vec()));
        assert_eq!(abstract_name(&sockaddr_un(b"/tmp/x")), None);
    }

    #[test]
    fn tcp_bind_addresses() {
        let wild = bind(
            Sock::Tcp(IpFamily::V4),
            &sockaddr_ip(Ipv4Addr::UNSPECIFIED.into(), 80),
            TcpBinds::Loopback,
        );
        assert_eq!(wild.verdict, Verdict::Refuse(Refusal::Wildcard));
        let mut unspec = sockaddr_ip(Ipv4Addr::UNSPECIFIED.into(), 80);
        unspec[..2].copy_from_slice(&(libc::AF_UNSPEC as u16).to_ne_bytes());
        assert_eq!(
            bind(Sock::Tcp(IpFamily::V4), &unspec, TcpBinds::Loopback).verdict,
            Verdict::Refuse(Refusal::Wildcard),
            "AF_UNSPEC with INADDR_ANY is the wildcard"
        );
        let mapped = sockaddr_ip("::ffff:127.0.0.1".parse().unwrap(), 80);
        let d = bind(Sock::Tcp(IpFamily::V6), &mapped, TcpBinds::Loopback);
        assert_eq!(d.verdict, Verdict::CarryOut);
        assert_eq!(d.addr, Some(Addr::Ip("127.0.0.1".parse().unwrap(), 80)));
        let v6_on_v4 = sockaddr_ip(Ipv6Addr::LOCALHOST.into(), 80);
        assert_eq!(
            bind(Sock::Tcp(IpFamily::V4), &v6_on_v4, TcpBinds::Loopback).verdict,
            Verdict::Fail(libc::EAFNOSUPPORT)
        );
    }
}
