//! The text of each field: addresses, ports, process lists, timers and the
//! extended, memory and TCP information, in ss's formats.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;

use crate::proc;
use crate::sock::{Addr, Db, Socket, TcpInfo, User, state};

/// C's printf `%.<prec>g`.
pub fn fmt_g(v: f64, prec: usize) -> String {
    if v == 0.0 {
        return "0".into();
    }
    if !v.is_finite() {
        return format!("{v}");
    }
    let p = prec.max(1);
    let e = format!("{:.*e}", p - 1, v);
    let (mant, exp) = e.split_once('e').unwrap();
    let exp: i32 = exp.parse().unwrap();
    if exp < -4 || exp >= p as i32 {
        let mant = trim_zeros(mant);
        let sign = if exp < 0 { '-' } else { '+' };
        format!("{mant}e{sign}{:02}", exp.abs())
    } else {
        let decimals = (p as i32 - 1 - exp).max(0) as usize;
        trim_zeros(&format!("{v:.decimals$}")).to_string()
    }
}

fn trim_zeros(s: &str) -> &str {
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.')
    } else {
        s
    }
}

/// A bit rate: the plain number with -n, else three digits and a unit.
pub fn bandwidth(bps: f64, numeric: bool) -> String {
    if numeric {
        return format!("{bps:.0}");
    }
    for (div, unit) in [(1e12, "T"), (1e9, "G"), (1e6, "M"), (1e3, "K")] {
        if bps >= div {
            return format!("{}{unit}", fmt_g(bps / div, 3));
        }
    }
    fmt_g(bps, 6)
}

/// A timer in milliseconds, as ss prints it: "624ms", "8.748sec", "52sec",
/// "1min34sec".
pub fn timer_time(ms: u32) -> String {
    let mut secs = (ms / 1000) % 60;
    let minutes = ms / 60_000;
    let mut msecs = ms % 1000;
    let mut s = String::new();
    if minutes > 0 {
        msecs = 0;
        let _ = write!(s, "{minutes}min");
        if minutes > 9 {
            secs = 0;
        }
    }
    if secs > 0 {
        if secs > 9 {
            msecs = 0;
        }
        let _ = write!(s, "{secs}{}", if msecs > 0 { "." } else { "sec" });
    }
    if msecs > 0 {
        let _ = write!(s, "{msecs:03}{}", if secs > 0 { "sec" } else { "ms" });
    }
    s
}

fn timer_name(t: u8) -> &'static str {
    match t {
        0 => "off",
        1 => "on",
        2 => "keepalive",
        3 => "timewait",
        4 => "persist",
        _ => "unknown",
    }
}

/// Netlink protocol names, as iproute2 spells them.
pub fn netlink_proto(p: u8) -> Option<&'static str> {
    Some(match p {
        0 => "rtnl",
        1 => "unused",
        2 => "usersock",
        3 => "fw",
        4 => "tcpdiag",
        5 => "nflog",
        6 => "xfrm",
        7 => "selinux",
        8 => "iscsi",
        9 => "audit",
        10 => "fiblookup",
        11 => "connector",
        12 => "nft",
        13 => "ip6fw",
        14 => "dec-rt",
        15 => "uevent",
        16 => "genl",
        18 => "scsi-trans",
        19 => "ecryptfs",
        20 => "rdma",
        21 => "crypto",
        22 => "smc",
        _ => return None,
    })
}

/// Ethernet protocol names for packet sockets.
pub fn ether_proto(p: u16) -> Option<&'static str> {
    Some(match p {
        0x0001 => "802_3",
        0x0003 => "all",
        0x0004 => "802_2",
        0x0800 => "ip",
        0x0806 => "arp",
        0x8035 => "rarp",
        0x8100 => "802.1Q",
        0x86dd => "ipv6",
        0x8863 => "pppoe_disc",
        0x8864 => "pppoe_sess",
        0x88a8 => "802.1ad",
        0x88cc => "lldp",
        _ => return None,
    })
}

/// SCTP association state names.
pub fn sctp_state(s: u8) -> &'static str {
    match s {
        0 => "CLOSED",
        1 => "COOKIE_WAIT",
        2 => "COOKIE_ECHOED",
        3 => "ESTAB",
        4 => "SHUTDOWN_PENDING",
        5 => "SHUTDOWN_SENT",
        6 => "SHUTDOWN_RECEIVED",
        7 => "ACK_SENT",
        _ => "UNKNOWN",
    }
}

/// What to print.
#[derive(Clone, Debug, Default)]
pub struct Show {
    pub numeric: bool,
    pub resolve: bool,
    pub extended: bool,
    pub memory: bool,
    pub info: bool,
    pub timers: bool,
    pub processes: bool,
    pub oneline: bool,
    pub cgroup: bool,
}

/// Name lookups, loaded on first use and cached.
pub struct Names {
    proc_root: PathBuf,
    services: Option<HashMap<(String, u16), String>>,
    protocols: Option<HashMap<u16, String>>,
    hosts: HashMap<IpAddr, Option<String>>,
    ifnames: HashMap<u32, Option<String>>,
    comms: HashMap<u32, Option<String>>,
    cgroups: Option<HashMap<u64, String>>,
    users: Option<HashMap<u32, Vec<User>>>,
}

impl Names {
    pub fn new(proc_root: PathBuf) -> Names {
        Names {
            proc_root,
            services: None,
            protocols: None,
            hosts: HashMap::new(),
            ifnames: HashMap::new(),
            comms: HashMap::new(),
            cgroups: None,
            users: None,
        }
    }

    pub fn service(&mut self, proto: &str, port: u16) -> Option<String> {
        self.services
            .get_or_insert_with(|| {
                proc::parse_services(&std::fs::read_to_string("/etc/services").unwrap_or_default())
            })
            .get(&(proto.to_string(), port))
            .cloned()
    }

    pub fn protocol(&mut self, n: u16) -> Option<String> {
        self.protocols
            .get_or_insert_with(|| {
                proc::parse_protocols(
                    &std::fs::read_to_string("/etc/protocols").unwrap_or_default(),
                )
            })
            .get(&n)
            .cloned()
    }

    pub fn host(&mut self, ip: IpAddr) -> Option<String> {
        self.hosts
            .entry(ip)
            .or_insert_with(|| proc::host_name(ip))
            .clone()
    }

    pub fn ifname(&mut self, i: u32) -> Option<String> {
        self.ifnames
            .entry(i)
            .or_insert_with(|| proc::ifname(i))
            .clone()
    }

    pub fn comm(&mut self, pid: u32) -> Option<String> {
        let root = self.proc_root.clone();
        self.comms
            .entry(pid)
            .or_insert_with(|| proc::comm(&root, pid))
            .clone()
    }

    pub fn cgroup(&mut self, id: u64) -> Option<String> {
        self.cgroups
            .get_or_insert_with(|| proc::cgroups(std::path::Path::new("/sys/fs/cgroup")))
            .get(&id)
            .cloned()
    }

    pub fn users(&mut self, inode: u32) -> Vec<User> {
        let root = self.proc_root.clone();
        self.users
            .get_or_insert_with(|| proc::users(&root))
            .get(&inode)
            .cloned()
            .unwrap_or_default()
    }
}

/// The address and port fields of one end of a socket.
pub fn endpoint(s: &Socket, peer: bool, show: &Show, names: &mut Names) -> (String, String) {
    let a = if peer { &s.peer } else { &s.local };
    match a {
        Addr::Inet { ip, port } => {
            let host = inet_host(*ip, s.v6only == Some(true), show, names);
            let host = if !peer && s.ifindex != 0 {
                let dev = names
                    .ifname(s.ifindex)
                    .unwrap_or_else(|| s.ifindex.to_string());
                format!("{host}%{dev}")
            } else {
                host
            };
            (format!("{host}:"), inet_port(s.db, *port, show, names))
        }
        Addr::Unix(name) => {
            let ino = if peer { s.peer_inode } else { s.inode };
            (
                format!("{} ", name.as_deref().unwrap_or("*")),
                ino.to_string(),
            )
        }
        Addr::Packet { proto, ifindex } => {
            let p = match ether_proto(*proto) {
                Some(n) if !show.numeric => n.to_string(),
                _ => format!("[{proto}]"),
            };
            let dev = if *ifindex == 0 {
                "*".to_string()
            } else {
                names
                    .ifname(*ifindex)
                    .unwrap_or_else(|| ifindex.to_string())
            };
            (format!("{p}:"), dev)
        }
        Addr::Netlink { proto, portid } => {
            let p = match netlink_proto(*proto) {
                Some(n) if !show.numeric => n.to_string(),
                _ => proto.to_string(),
            };
            let port = if show.numeric {
                (*portid as i32).to_string()
            } else if *portid == 0 {
                "kernel".to_string()
            } else {
                let id = *portid as i32;
                match (id > 0).then(|| names.comm(id as u32)).flatten() {
                    Some(c) => format!("{c}/{id}"),
                    None => id.to_string(),
                }
            };
            (format!("{p}:"), port)
        }
        Addr::None => ("*".to_string(), String::new()),
    }
}

fn inet_host(ip: IpAddr, v6only: bool, show: &Show, names: &mut Names) -> String {
    if let IpAddr::V6(a) = ip
        && a.is_unspecified()
        && !v6only
    {
        return "*".into();
    }
    let text = if show.resolve && !ip.is_unspecified() {
        names.host(ip).unwrap_or_else(|| ip.to_string())
    } else {
        ip.to_string()
    };
    if ip.is_ipv6() && text.contains(':') {
        format!("[{text}]")
    } else {
        text
    }
}

fn inet_port(db: Db, port: u16, show: &Show, names: &mut Names) -> String {
    if port == 0 {
        return "*".into();
    }
    if show.numeric {
        return port.to_string();
    }
    let name = if db == Db::Raw {
        names.protocol(port)
    } else {
        names.service(db.service_proto(), port)
    };
    name.unwrap_or_else(|| port.to_string())
}

/// `users:(("name",pid=1,fd=3),...)`.
pub fn users(list: &[User]) -> String {
    let parts: Vec<String> = list
        .iter()
        .map(|u| format!("(\"{}\",pid={},fd={})", u.name, u.pid, u.fd))
        .collect();
    format!("users:({})", parts.join(","))
}

/// The Process field.
pub fn process(s: &Socket, show: &Show, names: &mut Names) -> String {
    if !show.processes {
        return String::new();
    }
    if s.db == Db::Netlink {
        return if show.extended {
            format!(" sk=0 cb=0 groups=0x{:08x}", s.nl_groups.unwrap_or(0))
        } else {
            String::new()
        };
    }
    let list = names.users(s.inode);
    if list.is_empty() {
        String::new()
    } else {
        format!(" {}", users(&list))
    }
}

fn shutdown(sd: u8) -> String {
    format!(
        " {}-{}",
        if sd & 1 == 0 { '<' } else { '-' },
        if sd & 2 == 0 { '>' } else { '-' }
    )
}

fn skmem(m: &[u32]) -> String {
    let keys = ["r", "rb", "t", "tb", "f", "w", "o", "bl", "d"];
    let parts: Vec<String> = keys.iter().zip(m).map(|(k, v)| format!("{k}{v}")).collect();
    format!(" skmem:({})", parts.join(","))
}

fn cgroup(s: &Socket, names: &mut Names) -> String {
    match s.cgroup_id {
        Some(id) => match names.cgroup(id) {
            Some(p) => format!(" cgroup:{p}"),
            None => format!(" cgroup:unreachable:{id:x}"),
        },
        None => String::new(),
    }
}

/// The TCP information printed by -i.
pub fn tcp_info(t: &TcpInfo, s: &Socket, show: &Show) -> String {
    let mut o = String::new();
    if show.extended || show.timers {
        for (bit, name) in [
            (1, "ts"),
            (2, "sack"),
            (8, "ecn"),
            (16, "ecnseen"),
            (32, "fastopen"),
        ] {
            if t.options & bit != 0 {
                let _ = write!(o, " {name}");
            }
        }
    }
    if let Some(c) = &s.cong {
        let _ = write!(o, " {c}");
    }
    if t.options & 4 != 0 {
        let _ = write!(o, " wscale:{},{}", t.snd_wscale, t.rcv_wscale);
    }
    let ms = |v: u32| fmt_g(v as f64 / 1000.0, 6);
    if t.rto != 0 && t.rto != 3_000_000 {
        let _ = write!(o, " rto:{}", ms(t.rto));
    }
    if t.backoff != 0 {
        let _ = write!(o, " backoff:{}", t.backoff);
    }
    if t.rtt != 0 {
        let _ = write!(o, " rtt:{}/{}", ms(t.rtt), ms(t.rttvar));
    }
    if t.ato != 0 {
        let _ = write!(o, " ato:{}", ms(t.ato));
    }
    let nz = |o: &mut String, name: &str, v: u64| {
        if v != 0 {
            let _ = write!(o, " {name}:{v}");
        }
    };
    nz(&mut o, "mss", t.snd_mss as u64);
    nz(&mut o, "pmtu", t.pmtu as u64);
    nz(&mut o, "rcvmss", t.rcv_mss as u64);
    nz(&mut o, "advmss", t.advmss as u64);
    nz(&mut o, "cwnd", t.snd_cwnd as u64);
    if t.snd_ssthresh != 0 && t.snd_ssthresh < 0xffff {
        let _ = write!(o, " ssthresh:{}", t.snd_ssthresh);
    }
    nz(&mut o, "bytes_sent", t.bytes_sent);
    nz(&mut o, "bytes_retrans", t.bytes_retrans);
    nz(&mut o, "bytes_acked", t.bytes_acked);
    nz(&mut o, "bytes_received", t.bytes_received);
    nz(&mut o, "segs_out", t.segs_out as u64);
    nz(&mut o, "segs_in", t.segs_in as u64);
    nz(&mut o, "data_segs_out", t.data_segs_out as u64);
    nz(&mut o, "data_segs_in", t.data_segs_in as u64);
    if t.rtt != 0 {
        let bps = t.snd_cwnd as f64 * t.snd_mss as f64 * 8_000_000.0 / t.rtt as f64;
        if bps > 0.0 {
            let _ = write!(o, " send {}bps", bandwidth(bps, show.numeric));
        }
    }
    nz(&mut o, "lastsnd", t.last_data_sent as u64);
    nz(&mut o, "lastrcv", t.last_data_recv as u64);
    nz(&mut o, "lastack", t.last_ack_recv as u64);
    if t.pacing_rate != 0 && t.pacing_rate != u64::MAX {
        let _ = write!(
            o,
            " pacing_rate {}bps",
            bandwidth(t.pacing_rate as f64 * 8.0, show.numeric)
        );
        if t.max_pacing_rate != 0 && t.max_pacing_rate != u64::MAX {
            let _ = write!(
                o,
                "/{}bps",
                bandwidth(t.max_pacing_rate as f64 * 8.0, show.numeric)
            );
        }
    }
    if t.delivery_rate != 0 {
        let _ = write!(
            o,
            " delivery_rate {}bps",
            bandwidth(t.delivery_rate as f64 * 8.0, show.numeric)
        );
    }
    nz(&mut o, "delivered", t.delivered as u64);
    nz(&mut o, "delivered_ce", t.delivered_ce as u64);
    if t.app_limited {
        o.push_str(" app_limited");
    }
    if t.busy_time != 0 {
        let _ = write!(o, " busy:{}ms", t.busy_time / 1000);
        for (name, v) in [
            ("rwnd_limited", t.rwnd_limited),
            ("sndbuf_limited", t.sndbuf_limited),
        ] {
            if v != 0 {
                let _ = write!(
                    o,
                    " {name}:{}ms({:.1}%)",
                    v / 1000,
                    100.0 * v as f64 / t.busy_time as f64
                );
            }
        }
    }
    nz(&mut o, "unacked", t.unacked as u64);
    if t.retrans != 0 || t.total_retrans != 0 {
        let _ = write!(o, " retrans:{}/{}", t.retrans, t.total_retrans);
    }
    nz(&mut o, "lost", t.lost as u64);
    if s.state != state::LISTEN {
        nz(&mut o, "sacked", t.sacked as u64);
    }
    nz(&mut o, "dsack_dups", t.dsack_dups as u64);
    nz(&mut o, "fackets", t.fackets as u64);
    if t.reordering != 3 && t.reordering != 0 {
        let _ = write!(o, " reordering:{}", t.reordering);
    }
    nz(&mut o, "reord_seen", t.reord_seen as u64);
    if t.rcv_rtt != 0 {
        let _ = write!(o, " rcv_rtt:{}", ms(t.rcv_rtt));
    }
    nz(&mut o, "rcv_space", t.rcv_space as u64);
    nz(&mut o, "rcv_ssthresh", t.rcv_ssthresh as u64);
    nz(&mut o, "notsent", t.notsent_bytes as u64);
    if t.min_rtt != 0 && t.min_rtt != u32::MAX {
        let _ = write!(o, " minrtt:{}", ms(t.min_rtt));
    }
    nz(&mut o, "rcv_ooopack", t.rcv_ooopack as u64);
    nz(&mut o, "snd_wnd", t.snd_wnd as u64);
    nz(&mut o, "rcv_wnd", t.rcv_wnd as u64);
    nz(&mut o, "rehash", t.rehash as u64);
    if t.total_rto != 0 {
        let _ = write!(
            o,
            " rto_count:{} rto_recoveries:{} rto_time:{}ms",
            t.total_rto, t.total_rto_recoveries, t.total_rto_time
        );
    }
    o
}

/// The last column: timers, -e details, memory and TCP information.
pub fn extra(s: &Socket, show: &Show, names: &mut Names) -> String {
    let mut o = String::new();
    let nl = if show.oneline { "" } else { "\n\t" };
    match s.db {
        Db::UnixStream | Db::UnixDgram | Db::UnixSeq => {
            if show.memory
                && let Some(m) = &s.skmem
            {
                o.push_str(&skmem(m));
            }
            if show.extended {
                if let Some(sd) = s.shutdown {
                    o.push_str(&shutdown(sd));
                }
                if let Some((ino, dev)) = s.vfs {
                    let major = (dev >> 8) & 0xfff;
                    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
                    let _ = write!(o, " ino:{ino} dev:{major}/{minor}");
                }
                if let Some(icons) = &s.icons
                    && s.state == state::LISTEN
                {
                    o.push_str(" peers:");
                    for i in icons {
                        let _ = write!(o, " {i}");
                    }
                }
            }
        }
        Db::PacketRaw | Db::PacketDgram | Db::Netlink => {
            if show.extended && s.db != Db::Netlink {
                if let Some(uid) = s.uid.filter(|&u| u != 0) {
                    let _ = write!(o, " uid:{uid}");
                }
                let _ = write!(o, " ino:{} sk:{:x}", s.inode, s.cookie);
                if let Some(p) = &s.packet {
                    let _ = write!(o, "{nl}");
                    if show.oneline {
                        o.push(' ');
                    }
                    let _ = write!(o, "ver:{} cpy_thresh:{} flags(", p.version, p.copy_thresh);
                    for (bit, name) in [
                        (1, "running"),
                        (2, "auxdata"),
                        (4, "origdev"),
                        (8, "vnethdr"),
                        (16, "loss"),
                    ] {
                        if p.flags & bit != 0 {
                            let _ = write!(o, " {name}");
                        }
                    }
                    o.push_str(" )");
                }
            }
            if show.memory
                && let Some(m) = &s.skmem
            {
                o.push_str(&skmem(m));
            }
        }
        _ => {
            if show.timers && s.timer != 0 {
                let _ = write!(
                    o,
                    " timer:({},{},{})",
                    timer_name(s.timer),
                    timer_time(s.expires),
                    s.retrans
                );
            }
            if show.extended {
                if let Some(uid) = s.uid.filter(|&u| u != 0) {
                    let _ = write!(o, " uid:{uid}");
                }
                let _ = write!(o, " ino:{} sk:{:x}", s.inode, s.cookie);
                if let Some(m) = s.mark.filter(|&m| m != 0) {
                    let _ = write!(o, " fwmark:0x{m:x}");
                }
            }
            if show.extended || show.cgroup {
                o.push_str(&cgroup(s, names));
            }
            if show.extended {
                if let Some(v) = s.v6only {
                    let _ = write!(o, " v6only:{}", v as u8);
                }
                if let Some(sd) = s.shutdown {
                    o.push_str(&shutdown(sd));
                }
            }
            let tcpish = matches!(s.db, Db::Tcp | Db::Mptcp | Db::Sctp);
            if show.memory || (show.info && tcpish) {
                o.push_str(nl);
            }
            if show.memory {
                if let Some(m) = &s.skmem {
                    o.push_str(&skmem(m));
                } else if let Some(m) = s.meminfo {
                    let _ = write!(o, " mem:(r{},w{},f{},t{})", m[0], m[1], m[2], m[3]);
                }
            }
            if show.info {
                if let Some(t) = &s.tcp_info {
                    o.push_str(&tcp_info(t, s, show));
                } else if s.db == Db::Sctp {
                    if !s.sctp_locals.is_empty() {
                        let l: Vec<String> = s.sctp_locals.iter().map(|a| a.to_string()).collect();
                        let _ = write!(o, " locals:{}", l.join(","));
                    }
                    if !s.sctp_peers.is_empty() {
                        let l: Vec<String> = s.sctp_peers.iter().map(|a| a.to_string()).collect();
                        let _ = write!(o, " peers:{}", l.join(","));
                    }
                } else if let Some(c) = &s.cong
                    && tcpish
                {
                    let _ = write!(o, " {c}");
                }
                if let Some(u) = &s.ulp {
                    let _ = write!(o, " tcp-ulp-{u}");
                }
            }
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printf_g() {
        assert_eq!(fmt_g(0.024, 6), "0.024");
        assert_eq!(fmt_g(200.0, 6), "200");
        assert_eq!(fmt_g(0.0, 6), "0");
        assert_eq!(fmt_g(109.226666667, 3), "109");
        assert_eq!(fmt_g(68.928421053, 3), "68.9");
        assert_eq!(fmt_g(1234567.0, 6), "1.23457e+06");
        assert_eq!(fmt_g(0.00001, 6), "1e-05");
        assert_eq!(fmt_g(1.5, 6), "1.5");
        assert_eq!(fmt_g(f64::INFINITY, 6), "inf");
    }

    #[test]
    fn rates() {
        assert_eq!(bandwidth(109226666666.7, true), "109226666667");
        assert_eq!(bandwidth(109226666666.7, false), "109G");
        assert_eq!(bandwidth(218453333328.0, false), "218G");
        assert_eq!(bandwidth(68928421053.0, false), "68.9G");
        assert_eq!(bandwidth(2.5e12, false), "2.5T");
        assert_eq!(bandwidth(1.5e6, false), "1.5M");
        assert_eq!(bandwidth(1500.0, false), "1.5K");
        assert_eq!(bandwidth(999.0, false), "999");
    }

    #[test]
    fn timers() {
        assert_eq!(timer_time(624), "624ms");
        assert_eq!(timer_time(8748), "8.748sec");
        assert_eq!(timer_time(52_000), "52sec");
        assert_eq!(timer_time(52_400), "52sec");
        assert_eq!(timer_time(94_000), "1min34sec");
        assert_eq!(timer_time(700_000), "11min");
        assert_eq!(timer_time(0), "");
        assert_eq!(timer_name(2), "keepalive");
        assert_eq!(timer_name(9), "unknown");
    }

    #[test]
    fn names_tables() {
        assert_eq!(netlink_proto(0), Some("rtnl"));
        assert_eq!(netlink_proto(16), Some("genl"));
        assert_eq!(netlink_proto(17), None);
        assert_eq!(ether_proto(0x0806), Some("arp"));
        assert_eq!(ether_proto(0x888e), None);
        assert_eq!(sctp_state(3), "ESTAB");
        assert_eq!(sctp_state(99), "UNKNOWN");
        assert_eq!(shutdown(0), " <->");
        assert_eq!(shutdown(3), " ---");
        assert_eq!(
            users(&[User {
                name: "a".into(),
                pid: 1,
                fd: 2
            }]),
            "users:((\"a\",pid=1,fd=2))"
        );
    }

    fn names() -> Names {
        Names::new(PathBuf::from("/proc"))
    }

    #[test]
    fn inet_endpoints() {
        let mut n = names();
        let show = Show {
            numeric: true,
            ..Show::default()
        };
        let mut s = Socket::new(
            Db::Udp,
            state::CLOSE,
            Addr::Inet {
                ip: "::".parse().unwrap(),
                port: 5353,
            },
            Addr::Inet {
                ip: "::".parse().unwrap(),
                port: 0,
            },
        );
        assert_eq!(
            endpoint(&s, false, &show, &mut n),
            ("*:".into(), "5353".into())
        );
        assert_eq!(endpoint(&s, true, &show, &mut n), ("*:".into(), "*".into()));
        s.v6only = Some(true);
        assert_eq!(endpoint(&s, true, &show, &mut n).0, "[::]:");
        s.ifindex = 1;
        assert_eq!(endpoint(&s, false, &show, &mut n).0, "[::]%lo:");
        let named = Show::default();
        if std::fs::read_to_string("/etc/services").is_ok_and(|t| t.contains("mdns")) {
            assert_eq!(endpoint(&s, false, &named, &mut n).1, "mdns");
        }
        s.db = Db::Raw;
        s.local = Addr::Inet {
            ip: "::".parse().unwrap(),
            port: 58,
        };
        if std::fs::read_to_string("/etc/protocols").is_ok_and(|t| t.contains("ipv6-icmp")) {
            assert_eq!(endpoint(&s, false, &named, &mut n).1, "ipv6-icmp");
        }
        let resolve = Show {
            resolve: true,
            numeric: true,
            ..Show::default()
        };
        s.local = Addr::Inet {
            ip: "127.0.0.1".parse().unwrap(),
            port: 1,
        };
        s.ifindex = 0;
        assert!(!endpoint(&s, false, &resolve, &mut n).0.starts_with("127."));
    }

    #[test]
    fn other_endpoints() {
        let mut n = names();
        let show = Show::default();
        let num = Show {
            numeric: true,
            ..Show::default()
        };
        let mut s = Socket::new(
            Db::UnixStream,
            state::LISTEN,
            Addr::Unix(Some("/run/x".into())),
            Addr::Unix(None),
        );
        s.inode = 5;
        assert_eq!(
            endpoint(&s, false, &show, &mut n),
            ("/run/x ".into(), "5".into())
        );
        assert_eq!(endpoint(&s, true, &show, &mut n), ("* ".into(), "0".into()));
        s.local = Addr::Packet {
            proto: 0x0806,
            ifindex: 1,
        };
        assert_eq!(
            endpoint(&s, false, &show, &mut n),
            ("arp:".into(), "lo".into())
        );
        assert_eq!(endpoint(&s, false, &num, &mut n).0, "[2054]:");
        s.local = Addr::Packet {
            proto: 0x888e,
            ifindex: 0,
        };
        assert_eq!(
            endpoint(&s, false, &show, &mut n),
            ("[34958]:".into(), "*".into())
        );
        s.local = Addr::Netlink {
            proto: 0,
            portid: 0,
        };
        assert_eq!(
            endpoint(&s, false, &show, &mut n),
            ("rtnl:".into(), "kernel".into())
        );
        assert_eq!(endpoint(&s, false, &num, &mut n), ("0:".into(), "0".into()));
        s.local = Addr::Netlink {
            proto: 99,
            portid: -5i32 as u32,
        };
        assert_eq!(
            endpoint(&s, false, &show, &mut n),
            ("99:".into(), "-5".into())
        );
        let me = std::process::id();
        s.local = Addr::Netlink {
            proto: 16,
            portid: me,
        };
        assert!(
            endpoint(&s, false, &show, &mut n)
                .1
                .ends_with(&format!("/{me}"))
        );
        assert_eq!(endpoint(&s, true, &show, &mut n), ("* ".into(), "0".into()));
        s.peer = Addr::None;
        assert_eq!(endpoint(&s, true, &show, &mut n), ("*".into(), "".into()));
    }

    #[test]
    fn extras() {
        let mut n = names();
        let mut s = Socket::new(
            Db::Tcp,
            state::ESTABLISHED,
            Addr::Inet {
                ip: "127.0.0.1".parse().unwrap(),
                port: 1,
            },
            Addr::Inet {
                ip: "127.0.0.1".parse().unwrap(),
                port: 2,
            },
        );
        s.uid = Some(1000);
        s.inode = 7;
        s.cookie = 0x4176;
        s.shutdown = Some(0);
        s.timer = 2;
        s.expires = 624;
        s.mark = Some(3);
        s.cgroup_id = Some(u64::MAX);
        s.skmem = Some(vec![0, 131072, 0, 16384, 0, 0, 0, 0, 0]);
        s.cong = Some("cubic".into());
        s.ulp = Some("tls".into());
        s.tcp_info = Some(TcpInfo {
            options: 7,
            snd_wscale: 10,
            rcv_wscale: 10,
            rto: 200_000,
            rtt: 24,
            rttvar: 12,
            snd_mss: 32768,
            snd_cwnd: 10,
            busy_time: 2000,
            rwnd_limited: 1000,
            retrans: 1,
            reordering: 5,
            snd_ssthresh: 7,
            min_rtt: 24,
            total_rto: 1,
            pacing_rate: 10,
            max_pacing_rate: 20,
            delivery_rate: 5,
            app_limited: true,
            ..TcpInfo::default()
        });
        let show = Show {
            numeric: true,
            extended: true,
            memory: true,
            info: true,
            timers: true,
            ..Show::default()
        };
        let e = extra(&s, &show, &mut n);
        assert!(
            e.starts_with(" timer:(keepalive,624ms,0) uid:1000 ino:7 sk:4176 fwmark:0x3"),
            "{e}"
        );
        assert!(e.contains(" cgroup:unreachable:ffffffffffffffff <->\n\t skmem:(r0,rb131072,t0,tb16384,f0,w0,o0,bl0,d0) ts sack cubic wscale:10,10 rto:200 rtt:0.024/0.012 mss:32768 cwnd:10 ssthresh:7"), "{e}");
        assert!(e.contains(" send 109226666667bps"));
        assert!(e.contains(" pacing_rate 80bps/160bps delivery_rate 40bps app_limited busy:2ms rwnd_limited:1ms(50.0%) retrans:1/0 reordering:5 minrtt:0.024 rto_count:1"), "{e}");
        assert!(e.ends_with(" tcp-ulp-tls"));
        let one = Show {
            oneline: true,
            ..show.clone()
        };
        assert!(!extra(&s, &one, &mut n).contains('\n'));
        s.skmem = None;
        s.meminfo = Some([1, 2, 3, 4]);
        assert!(extra(&s, &show, &mut n).contains(" mem:(r1,w2,f3,t4)"));
        s.db = Db::Sctp;
        s.tcp_info = None;
        s.sctp_locals = vec!["127.0.0.1".parse().unwrap()];
        s.sctp_peers = vec!["127.0.0.2".parse().unwrap()];
        assert!(extra(&s, &show, &mut n).contains(" locals:127.0.0.1 peers:127.0.0.2"));
        s.db = Db::Mptcp;
        assert!(extra(&s, &show, &mut n).contains(" cubic"));
    }

    #[test]
    fn unix_packet_netlink_extras() {
        let mut n = names();
        let show = Show {
            extended: true,
            memory: true,
            processes: true,
            ..Show::default()
        };
        let mut s = Socket::new(
            Db::UnixStream,
            state::LISTEN,
            Addr::Unix(Some("/x".into())),
            Addr::None,
        );
        s.shutdown = Some(0);
        s.vfs = Some((6554313, 266338305));
        s.icons = Some(vec![12]);
        s.skmem = Some(vec![0; 9]);
        assert_eq!(
            extra(&s, &show, &mut n),
            " skmem:(r0,rb0,t0,tb0,f0,w0,o0,bl0,d0) <-> ino:6554313 dev:0/65025 peers: 12"
        );
        s.db = Db::PacketDgram;
        s.uid = Some(5);
        s.inode = 1;
        s.cookie = 0x3cb0;
        s.packet = Some(crate::sock::PacketInfo {
            flags: 1,
            ..Default::default()
        });
        s.skmem = None;
        assert_eq!(
            extra(&s, &show, &mut n),
            " uid:5 ino:1 sk:3cb0\n\tver:0 cpy_thresh:0 flags( running )"
        );
        let one = Show {
            oneline: true,
            ..show.clone()
        };
        assert!(extra(&s, &one, &mut n).contains(" sk:3cb0 ver:0"));
        s.db = Db::Netlink;
        s.nl_groups = Some(0x555);
        assert_eq!(process(&s, &show, &mut n), " sk=0 cb=0 groups=0x00000555");
        assert_eq!(extra(&s, &show, &mut n), "");
        let p = Show {
            processes: true,
            ..Show::default()
        };
        assert_eq!(process(&s, &p, &mut n), "");
        assert_eq!(process(&s, &Show::default(), &mut n), "");
    }
}
