//! Everything read from /proc and /etc: the /proc/net socket tables used
//! when sock_diag is not available, the socket to process map for -p,
//! counters for -s, and the service, protocol, interface, host and cgroup
//! names used in the output.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::sock::{Addr, Db, Socket, User, state};

/// The proc root: $PROC_ROOT if set (as ss honours it), else /proc.
pub fn root() -> PathBuf {
    std::env::var_os("PROC_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/proc"))
}

fn hex_u32(s: &str) -> Option<u32> {
    u32::from_str_radix(s, 16).ok()
}

/// An address:port pair from /proc/net/{tcp,udp,raw}{,6}. Addresses are
/// printed as the in-memory words in hex, so they convert back with the
/// host's byte order.
fn proc_endpoint(s: &str) -> Option<(IpAddr, u16)> {
    let (a, p) = s.split_once(':')?;
    let port = u16::from_str_radix(p, 16).ok()?;
    let ip = match a.len() {
        8 => IpAddr::V4(Ipv4Addr::from(hex_u32(a)?.to_ne_bytes())),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&hex_u32(&a[i * 8..i * 8 + 8])?.to_ne_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => return None,
    };
    Some((ip, port))
}

/// Parses /proc/net/tcp, udp, raw and their IPv6 versions.
pub fn parse_inet(text: &str, db: Db) -> Vec<Socket> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let (Some((lip, lport)), Some((rip, rport))) = (proc_endpoint(f[1]), proc_endpoint(f[2]))
        else {
            continue;
        };
        let Some(st) = hex_u32(f[3]) else { continue };
        let mut s = Socket::new(
            db,
            st as u8,
            Addr::Inet {
                ip: lip,
                port: lport,
            },
            Addr::Inet {
                ip: rip,
                port: rport,
            },
        );
        if let Some((tx, rx)) = f[4].split_once(':') {
            s.sq = hex_u32(tx).unwrap_or(0);
            s.rq = hex_u32(rx).unwrap_or(0);
        }
        if let Some((tr, when)) = f[5].split_once(':') {
            s.timer = hex_u32(tr).unwrap_or(0) as u8;
            // Clock ticks at USER_HZ (100).
            s.expires = hex_u32(when).unwrap_or(0).saturating_mul(10);
        }
        s.retrans = hex_u32(f[6]).unwrap_or(0) as u8;
        s.uid = f[7].parse().ok();
        s.inode = f[9].parse().unwrap_or(0);
        out.push(s);
    }
    out
}

/// Parses /proc/net/unix. Peers and queue sizes are not in the file.
pub fn parse_unix(text: &str) -> Vec<Socket> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 7 {
            continue;
        }
        let db = match hex_u32(f[4]) {
            Some(1) => Db::UnixStream,
            Some(2) => Db::UnixDgram,
            Some(5) => Db::UnixSeq,
            _ => continue,
        };
        let flags = hex_u32(f[3]).unwrap_or(0);
        let st = match hex_u32(f[5]) {
            _ if flags & 0x10000 != 0 => state::LISTEN,
            Some(2) => state::SYN_SENT,
            Some(3) => state::ESTABLISHED,
            _ => state::CLOSE,
        };
        let name = f.get(7).map(|n| n.to_string());
        let mut s = Socket::new(db, st, Addr::Unix(name), Addr::Unix(None));
        s.inode = f[6].parse().unwrap_or(0);
        out.push(s);
    }
    out
}

/// Parses /proc/net/packet.
pub fn parse_packet(text: &str) -> Vec<Socket> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 9 {
            continue;
        }
        let db = match f[2] {
            "3" => Db::PacketRaw,
            "2" => Db::PacketDgram,
            _ => continue,
        };
        let mut s = Socket::new(
            db,
            state::CLOSE,
            Addr::Packet {
                proto: u16::from_str_radix(f[3], 16).unwrap_or(0),
                ifindex: f[4].parse().unwrap_or(0),
            },
            Addr::None,
        );
        s.rq = f[6].parse().unwrap_or(0);
        s.uid = f[7].parse().ok();
        s.inode = f[8].parse().unwrap_or(0);
        out.push(s);
    }
    out
}

/// Parses /proc/net/netlink.
pub fn parse_netlink(text: &str) -> Vec<Socket> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let proto: u8 = f[1].parse().unwrap_or(0);
        let portid = f[2]
            .parse::<u32>()
            .or_else(|_| f[2].parse::<i32>().map(|v| v as u32))
            .unwrap_or(0);
        let mut s = Socket::new(
            Db::Netlink,
            state::CLOSE,
            Addr::Netlink { proto, portid },
            Addr::None,
        );
        s.nl_groups = hex_u32(f[3]);
        s.rq = f[4].parse().unwrap_or(0);
        s.sq = f[5].parse().unwrap_or(0);
        s.inode = f[9].parse().unwrap_or(0);
        out.push(s);
    }
    out
}

/// Reads one /proc/net table for a socket table and family, under `root`.
pub fn read_table(root: &Path, db: Db, v6: bool) -> Option<Vec<Socket>> {
    let name = match db {
        Db::Tcp => "tcp",
        Db::Udp => "udp",
        Db::Raw => "raw",
        Db::UnixStream | Db::UnixDgram | Db::UnixSeq => "unix",
        Db::PacketRaw | Db::PacketDgram => "packet",
        Db::Netlink => "netlink",
        Db::Mptcp | Db::Sctp => return None,
    };
    let file = if v6 && db.is_inet() {
        format!("{name}6")
    } else {
        name.to_string()
    };
    let text = fs::read_to_string(root.join("net").join(file)).ok()?;
    Some(match db {
        Db::UnixStream | Db::UnixDgram | Db::UnixSeq => parse_unix(&text),
        Db::PacketRaw | Db::PacketDgram => parse_packet(&text),
        Db::Netlink => parse_netlink(&text),
        _ => parse_inet(&text, db),
    })
}

/// The command name in `/proc/<pid>/stat`, between the first "(" and the
/// last ")".
pub fn comm_from_stat(stat: &str) -> Option<String> {
    let a = stat.find('(')?;
    let b = stat.rfind(')')?;
    (b > a).then(|| stat[a + 1..b].to_string())
}

/// The command name of a process.
pub fn comm(root: &Path, pid: u32) -> Option<String> {
    let stat = fs::read_to_string(root.join(pid.to_string()).join("stat")).ok()?;
    comm_from_stat(&stat)
}

/// The socket inode in a `/proc/<pid>/fd` link target such as `socket:[123]`.
pub fn socket_inode(link: &str) -> Option<u32> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// Maps socket inodes to the processes holding them, by walking
/// `/proc/<pid>/fd`. Processes whose fds can't be read (other users' without
/// privileges) are skipped. Each list is in ss's order: the last process
/// and fd found come first.
pub fn users(root: &Path) -> HashMap<u32, Vec<User>> {
    let mut map: HashMap<u32, Vec<User>> = HashMap::new();
    let Ok(dir) = fs::read_dir(root) else {
        return map;
    };
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(fds) = fs::read_dir(e.path().join("fd")) else {
            continue;
        };
        let mut name = None;
        for fd in fds.flatten() {
            let Some(fdnum) = fd.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some(ino) = target.to_str().and_then(socket_inode) else {
                continue;
            };
            if name.is_none() {
                name = Some(comm(root, pid).unwrap_or_default());
            }
            map.entry(ino).or_default().push(User {
                name: name.clone().unwrap_or_default(),
                pid,
                fd: fdnum,
            });
        }
    }
    for v in map.values_mut() {
        v.reverse();
    }
    map
}

/// Counters for -s, from /proc/net/sockstat, sockstat6 and snmp.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SockStat {
    pub sockets: u32,
    pub tcp_inuse: u32,
    pub tcp_orphan: u32,
    pub tcp_tw: u32,
    pub tcp_alloc: u32,
    pub tcp6_inuse: u32,
    pub udp: u32,
    pub udp6: u32,
    pub raw: u32,
    pub raw6: u32,
    pub frag: u32,
    pub frag6: u32,
    pub tcp_estab: u32,
}

fn stat_value(text: &str, section: &str, key: &str) -> u32 {
    for line in text.lines() {
        let mut w = line.split_whitespace();
        if w.next() != Some(section) {
            continue;
        }
        let words: Vec<&str> = w.collect();
        for pair in words.chunks(2) {
            if pair.len() == 2 && pair[0] == key {
                return pair[1].parse().unwrap_or(0);
            }
        }
    }
    0
}

/// The value of a column in a /proc/net/snmp section ("Tcp:" and so on):
/// a header line of names followed by a line of values.
fn snmp_value(text: &str, section: &str, key: &str) -> u32 {
    let mut lines = text.lines().filter(|l| l.starts_with(section));
    let (Some(names), Some(values)) = (lines.next(), lines.next()) else {
        return 0;
    };
    names
        .split_whitespace()
        .zip(values.split_whitespace())
        .find(|(n, _)| *n == key)
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0)
}

impl SockStat {
    pub fn parse(sockstat: &str, sockstat6: &str, snmp: &str) -> SockStat {
        SockStat {
            sockets: stat_value(sockstat, "sockets:", "used"),
            tcp_inuse: stat_value(sockstat, "TCP:", "inuse"),
            tcp_orphan: stat_value(sockstat, "TCP:", "orphan"),
            tcp_tw: stat_value(sockstat, "TCP:", "tw"),
            tcp_alloc: stat_value(sockstat, "TCP:", "alloc"),
            tcp6_inuse: stat_value(sockstat6, "TCP6:", "inuse"),
            udp: stat_value(sockstat, "UDP:", "inuse"),
            udp6: stat_value(sockstat6, "UDP6:", "inuse"),
            raw: stat_value(sockstat, "RAW:", "inuse"),
            raw6: stat_value(sockstat6, "RAW6:", "inuse"),
            frag: stat_value(sockstat, "FRAG:", "inuse"),
            frag6: stat_value(sockstat6, "FRAG6:", "inuse"),
            tcp_estab: snmp_value(snmp, "Tcp:", "CurrEstab"),
        }
    }

    pub fn read(root: &Path) -> SockStat {
        let r = |f: &str| fs::read_to_string(root.join("net").join(f)).unwrap_or_default();
        SockStat::parse(&r("sockstat"), &r("sockstat6"), &r("snmp"))
    }
}

/// Service names from /etc/services: (protocol, port) to the first name.
pub fn parse_services(text: &str) -> HashMap<(String, u16), String> {
    let mut m = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut w = line.split_whitespace();
        let (Some(name), Some(pp)) = (w.next(), w.next()) else {
            continue;
        };
        let Some((port, proto)) = pp.split_once('/') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        m.entry((proto.to_string(), port))
            .or_insert_with(|| name.to_string());
    }
    m
}

/// Protocol names from /etc/protocols, by number.
pub fn parse_protocols(text: &str) -> HashMap<u16, String> {
    let mut m = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut w = line.split_whitespace();
        let (Some(name), Some(num)) = (w.next(), w.next()) else {
            continue;
        };
        if let Ok(n) = num.parse::<u16>() {
            m.entry(n).or_insert_with(|| name.to_string());
        }
    }
    m
}

/// Interface name for an index.
pub fn ifname(index: u32) -> Option<String> {
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: buf has IF_NAMESIZE bytes as if_indextoname requires.
    let p = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    if p.is_null() {
        return None;
    }
    // SAFETY: on success buf holds a NUL-terminated name.
    Some(
        unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned(),
    )
}

/// Interface index for a name, or the name as a number.
pub fn ifindex(name: &str) -> Option<u32> {
    if let Ok(n) = name.parse() {
        return Some(n);
    }
    let c = CString::new(name).ok()?;
    // SAFETY: c is a valid NUL-terminated string.
    let i = unsafe { libc::if_nametoindex(c.as_ptr()) };
    (i != 0).then_some(i)
}

/// Reverse lookup of an address, through the system resolver.
pub fn host_name(ip: IpAddr) -> Option<String> {
    let mut host = [0 as libc::c_char; 1025];
    // SAFETY: the sockaddr structs are fully initialised and their sizes
    // are passed; host is large enough for NI_MAXHOST.
    let rc = unsafe {
        match ip {
            IpAddr::V4(a) => {
                let mut sa: libc::sockaddr_in = std::mem::zeroed();
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_addr.s_addr = u32::from_ne_bytes(a.octets());
                libc::getnameinfo(
                    (&sa as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as u32,
                    host.as_mut_ptr(),
                    host.len() as u32,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
            IpAddr::V6(a) => {
                let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_addr.s6_addr = a.octets();
                libc::getnameinfo(
                    (&sa as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as u32,
                    host.as_mut_ptr(),
                    host.len() as u32,
                    std::ptr::null_mut(),
                    0,
                    libc::NI_NAMEREQD,
                )
            }
        }
    };
    if rc != 0 {
        return None;
    }
    // SAFETY: getnameinfo wrote a NUL-terminated name.
    Some(
        unsafe { CStr::from_ptr(host.as_ptr()) }
            .to_string_lossy()
            .into_owned(),
    )
}

/// Maps cgroup ids (the cgroup directory's inode in cgroup2) to paths
/// below the cgroup mount.
pub fn cgroups(mount: &Path) -> HashMap<u64, String> {
    let mut m = HashMap::new();
    let mut stack = vec![(mount.to_path_buf(), "/".to_string())];
    while let Some((dir, rel)) = stack.pop() {
        if let Ok(md) = fs::metadata(&dir) {
            m.insert(md.ino(), rel.clone());
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                let name = e.file_name().to_string_lossy().into_owned();
                let child = if rel == "/" {
                    format!("/{name}")
                } else {
                    format!("{rel}/{name}")
                };
                stack.push((e.path(), child));
            }
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:94EF 00000000:0000 0A 00000000:00000005 00:00000000 00000000  1000        0 72222526 1 0000000000000000 100 0 0 10 0
   1: 0100007F:BDD6 0100007F:94EF 01 00000010:00000000 02:0000012C 00000003  1000        0 72222527 1 0000000000000000 20 4 30 10 -1
   2: bad
";

    #[test]
    fn proc_tcp() {
        let v = parse_inet(TCP, Db::Tcp);
        assert_eq!(v.len(), 2);
        assert_eq!(
            v[0].local,
            Addr::Inet {
                ip: "127.0.0.1".parse().unwrap(),
                port: 38127
            }
        );
        assert_eq!(v[0].state, state::LISTEN);
        assert_eq!(v[0].rq, 5);
        assert_eq!(v[0].inode, 72222526);
        assert_eq!(v[0].uid, Some(1000));
        assert_eq!(v[1].state, state::ESTABLISHED);
        assert_eq!(v[1].sq, 16);
        assert_eq!(v[1].timer, 2);
        assert_eq!(v[1].expires, 3000);
        assert_eq!(v[1].retrans, 3);
        assert_eq!(v[1].rport(), Some(38127));
    }

    #[test]
    fn proc_tcp6() {
        let t = "hdr
   0: 00000000000000000000000001000000:AA33 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 72222529 1 0 100 0 0 10 0
";
        let v = parse_inet(t, Db::Tcp);
        assert_eq!(
            v[0].local,
            Addr::Inet {
                ip: "::1".parse().unwrap(),
                port: 43571
            }
        );
        assert!(proc_endpoint("123:1").is_none());
        assert!(proc_endpoint("nocolon").is_none());
    }

    #[test]
    fn proc_unix() {
        let t = "Num       RefCount Protocol Flags    Type St Inode Path
0000000000000000: 00000002 00000000 00010000 0001 01 72222532 /tmp/ss.sock
0000000000000000: 00000003 00000000 00000000 0001 03 72222534 /tmp/ss.sock
0000000000000000: 00000003 00000000 00000000 0002 01 9914356
0000000000000000: 00000003 00000000 00000000 0005 02 5 @abs
0000000000000000: 00000003 00000000 00000000 0009 02 6
";
        let v = parse_unix(t);
        assert_eq!(v.len(), 4);
        assert_eq!(v[0].state, state::LISTEN);
        assert_eq!(v[0].local, Addr::Unix(Some("/tmp/ss.sock".into())));
        assert_eq!(v[1].state, state::ESTABLISHED);
        assert_eq!(v[2].db, Db::UnixDgram);
        assert_eq!(v[2].local, Addr::Unix(None));
        assert_eq!(v[3].db, Db::UnixSeq);
        assert_eq!(v[3].state, state::SYN_SENT);
    }

    #[test]
    fn proc_packet_netlink() {
        let p = "sk               RefCnt Type Proto  Iface R Rmem   User   Inode
00000000e6bd69db 3      2    0806   3     1 0      0      12580
00000000e6bd69db 3      3    0003   0     1 0      0      12581
00000000e6bd69db 3      9    0003   0     1 0      0      12581
";
        let v = parse_packet(p);
        assert_eq!(v.len(), 2);
        assert_eq!(
            v[0].local,
            Addr::Packet {
                proto: 0x0806,
                ifindex: 3
            }
        );
        assert_eq!(v[1].db, Db::PacketRaw);
        let n = "sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode
000000009c6190ad 0   1321734    00000555 0        0        0     2        0        71953626
000000009c6190ad 16  -105337    00000000 0        0        0     2        0        7
";
        let v = parse_netlink(n);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].nl_groups, Some(0x555));
        assert_eq!(
            v[1].local,
            Addr::Netlink {
                proto: 16,
                portid: -105337i32 as u32
            }
        );
    }

    #[test]
    fn stat_comm_and_links() {
        assert_eq!(
            comm_from_stat("123 (tmux: server) S 1 2").as_deref(),
            Some("tmux: server")
        );
        assert_eq!(comm_from_stat("garbage"), None);
        assert_eq!(socket_inode("socket:[42]"), Some(42));
        assert_eq!(socket_inode("pipe:[42]"), None);
    }

    #[test]
    fn sockstat() {
        let s = SockStat::parse(
            "sockets: used 670\nTCP: inuse 30 orphan 1 tw 3 alloc 32 mem 1\nUDP: inuse 3 mem 1\nRAW: inuse 0\nFRAG: inuse 2 memory 0\n",
            "TCP6: inuse 1\nUDP6: inuse 9\nRAW6: inuse 2\nFRAG6: inuse 0 memory 0\n",
            "Tcp: RtoAlgorithm CurrEstab InSegs\nTcp: 1 23 9\n",
        );
        assert_eq!(s.sockets, 670);
        assert_eq!(s.tcp_alloc, 32);
        assert_eq!(s.tcp_orphan, 1);
        assert_eq!(s.tcp6_inuse, 1);
        assert_eq!(s.udp6, 9);
        assert_eq!(s.raw6, 2);
        assert_eq!(s.frag, 2);
        assert_eq!(s.tcp_estab, 23);
        assert_eq!(SockStat::parse("", "", "").sockets, 0);
    }

    #[test]
    fn etc_files() {
        let s = parse_services("http 80/tcp www # web\nhttp 80/udp\n# c\nbad\nx y/tcp\n");
        assert_eq!(s.get(&("tcp".into(), 80)).map(String::as_str), Some("http"));
        assert_eq!(s.len(), 2);
        let p = parse_protocols("ipv6-icmp 58 IPv6-ICMP\n#x\nbad\n");
        assert_eq!(p.get(&58).map(String::as_str), Some("ipv6-icmp"));
    }

    #[test]
    fn interfaces_and_hosts() {
        assert_eq!(ifname(1).as_deref(), Some("lo"));
        assert_eq!(ifindex("lo"), Some(1));
        assert_eq!(ifindex("7"), Some(7));
        assert_eq!(ifindex("no-such-if0"), None);
        assert_eq!(ifname(0), None);
        assert!(host_name("127.0.0.1".parse().unwrap()).is_some());
        let _ = host_name("::1".parse().unwrap());
    }

    #[test]
    fn this_process() {
        let root = Path::new("/proc");
        let pid = std::process::id();
        assert!(comm(root, pid).is_some());
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let u = users(root);
        assert!(u.values().flatten().any(|x| x.pid == pid));
        drop(l);
        let tables = read_table(root, Db::Tcp, false).unwrap();
        assert!(!tables.is_empty());
        assert!(read_table(root, Db::Sctp, false).is_none());
        let _ = SockStat::read(root);
        let cg = cgroups(Path::new("/sys/fs/cgroup"));
        assert!(cg.values().any(|p| p == "/"));
    }
}
