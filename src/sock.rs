//! The socket model shared by the netlink and /proc readers, and the
//! tables, states and families ss uses to pick what to show.

use std::net::IpAddr;

/// Socket states, numbered as the kernel numbers TCP states. Unix, UDP,
/// raw, packet and netlink sockets reuse ESTABLISHED, CLOSE and LISTEN.
pub mod state {
    pub const UNKNOWN: u8 = 0;
    pub const ESTABLISHED: u8 = 1;
    pub const SYN_SENT: u8 = 2;
    pub const SYN_RECV: u8 = 3;
    pub const FIN_WAIT1: u8 = 4;
    pub const FIN_WAIT2: u8 = 5;
    pub const TIME_WAIT: u8 = 6;
    pub const CLOSE: u8 = 7;
    pub const CLOSE_WAIT: u8 = 8;
    pub const LAST_ACK: u8 = 9;
    pub const LISTEN: u8 = 10;
    pub const CLOSING: u8 = 11;
    pub const NEW_SYN_RECV: u8 = 12;
    pub const BOUND_INACTIVE: u8 = 13;

    /// Every state but BOUND_INACTIVE, which only -B asks for.
    pub const ALL: u32 = (1 << 13) - 1;
    /// What ss shows by default: everything but listening, closed,
    /// TIME-WAIT and SYN-RECV sockets.
    pub const CONN: u32 =
        ALL & !((1 << LISTEN) | (1 << CLOSE) | (1 << TIME_WAIT) | (1 << SYN_RECV));

    const NAMES: [&str; 14] = [
        "UNKNOWN",
        "ESTAB",
        "SYN-SENT",
        "SYN-RECV",
        "FIN-WAIT-1",
        "FIN-WAIT-2",
        "TIME-WAIT",
        "UNCONN",
        "CLOSE-WAIT",
        "LAST-ACK",
        "LISTEN",
        "CLOSING",
        "NEW-SYN-RECV",
        "BOUND-INACTIVE",
    ];

    /// The name ss prints in the State column.
    pub fn name(s: u8) -> &'static str {
        NAMES.get(s as usize).copied().unwrap_or("UNKNOWN")
    }

    /// The states a `state` or `exclude` word in a filter stands for.
    pub fn parse(word: &str) -> Option<u32> {
        let w = word.to_ascii_lowercase();
        let bit = |s: u8| 1u32 << s;
        Some(match w.as_str() {
            "all" => ALL,
            "connected" => CONN,
            "synchronized" => CONN & !bit(SYN_SENT),
            "bucket" => bit(SYN_RECV) | bit(TIME_WAIT),
            "big" => ALL & !(bit(SYN_RECV) | bit(TIME_WAIT)),
            "established" => bit(ESTABLISHED),
            "syn-sent" => bit(SYN_SENT),
            "syn-recv" => bit(SYN_RECV),
            "fin-wait-1" => bit(FIN_WAIT1),
            "fin-wait-2" => bit(FIN_WAIT2),
            "time-wait" => bit(TIME_WAIT),
            "closed" | "unconnected" => bit(CLOSE),
            "close-wait" => bit(CLOSE_WAIT),
            "last-ack" => bit(LAST_ACK),
            "listening" | "listen" => bit(LISTEN),
            "closing" => bit(CLOSING),
            "bound-inactive" => bit(BOUND_INACTIVE),
            _ => return None,
        })
    }
}

/// Address families, as bits of a mask.
pub mod family {
    pub const INET: u32 = 1;
    pub const INET6: u32 = 2;
    pub const UNIX: u32 = 4;
    pub const PACKET: u32 = 8;
    pub const NETLINK: u32 = 16;
    pub const ALL: u32 = INET | INET6 | UNIX | PACKET | NETLINK;

    /// The tables a family brings in when no table was named for it.
    pub fn default_dbs(f: u32) -> u32 {
        use super::Db;
        match f {
            INET | INET6 => Db::INET_MASK,
            UNIX => Db::UNIX_MASK,
            PACKET => Db::PACKET_MASK,
            NETLINK => Db::Netlink.bit(),
            _ => 0,
        }
    }

    /// The states a family brings in.
    pub fn default_states(f: u32) -> u32 {
        match f {
            PACKET | NETLINK => 1 << super::state::CLOSE,
            _ => super::state::CONN,
        }
    }

    /// Parses an -f argument.
    pub fn parse(name: &str) -> Option<u32> {
        Some(match name {
            "inet" => INET,
            "inet6" => INET6,
            "link" | "packet" => PACKET,
            "unix" | "local" => UNIX,
            "netlink" => NETLINK,
            _ => return None,
        })
    }
}

/// The socket tables ss knows about, in the order it prints them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Db {
    Netlink,
    PacketRaw,
    PacketDgram,
    UnixStream,
    UnixDgram,
    UnixSeq,
    Raw,
    Udp,
    Tcp,
    Mptcp,
    Sctp,
}

impl Db {
    pub const ALL: [Db; 11] = [
        Db::Netlink,
        Db::PacketRaw,
        Db::PacketDgram,
        Db::UnixStream,
        Db::UnixDgram,
        Db::UnixSeq,
        Db::Raw,
        Db::Udp,
        Db::Tcp,
        Db::Mptcp,
        Db::Sctp,
    ];
    pub const INET_MASK: u32 = (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10);
    pub const UNIX_MASK: u32 = (1 << 3) | (1 << 4) | (1 << 5);
    pub const PACKET_MASK: u32 = (1 << 1) | (1 << 2);
    pub const MASK: u32 = (1 << 11) - 1;

    pub fn bit(self) -> u32 {
        1 << (self as u32)
    }

    /// The Netid column.
    pub fn netid(self) -> &'static str {
        match self {
            Db::Netlink => "nl",
            Db::PacketRaw => "p_raw",
            Db::PacketDgram => "p_dgr",
            Db::UnixStream => "u_str",
            Db::UnixDgram => "u_dgr",
            Db::UnixSeq => "u_seq",
            Db::Raw => "raw",
            Db::Udp => "udp",
            Db::Tcp => "tcp",
            Db::Mptcp => "mptcp",
            Db::Sctp => "sctp",
        }
    }

    /// The states a table shows when it is selected without -a, -l or a
    /// state filter.
    pub fn default_states(self) -> u32 {
        match self {
            Db::Tcp | Db::Mptcp | Db::Sctp | Db::UnixStream | Db::UnixDgram | Db::UnixSeq => {
                state::CONN
            }
            Db::Udp => 1 << state::ESTABLISHED,
            _ => 1 << state::CLOSE,
        }
    }

    /// The family mask a table belongs to.
    pub fn families(self) -> u32 {
        match self {
            Db::Netlink => family::NETLINK,
            Db::PacketRaw | Db::PacketDgram => family::PACKET,
            Db::UnixStream | Db::UnixDgram | Db::UnixSeq => family::UNIX,
            _ => family::INET | family::INET6,
        }
    }

    pub fn is_inet(self) -> bool {
        self.bit() & Self::INET_MASK != 0
    }

    /// The protocol name used to look up service names.
    pub fn service_proto(self) -> &'static str {
        match self {
            Db::Udp => "udp",
            Db::Sctp => "sctp",
            _ => "tcp",
        }
    }

    /// The tables an -A word stands for. "all" leaves out packet and
    /// netlink sockets, as ss does.
    pub fn parse_query(word: &str) -> Option<u32> {
        Some(match word {
            "all" => Self::INET_MASK | Self::UNIX_MASK,
            "inet" => Self::INET_MASK,
            "tcp" => Db::Tcp.bit(),
            "mptcp" => Db::Mptcp.bit(),
            "udp" => Db::Udp.bit(),
            "raw" => Db::Raw.bit(),
            "sctp" => Db::Sctp.bit(),
            "unix" => Self::UNIX_MASK,
            "unix_stream" | "u_str" => Db::UnixStream.bit(),
            "unix_dgram" | "u_dgr" => Db::UnixDgram.bit(),
            "unix_seqpacket" | "u_seq" => Db::UnixSeq.bit(),
            "packet" => Self::PACKET_MASK,
            "packet_raw" | "p_raw" => Db::PacketRaw.bit(),
            "packet_dgram" | "p_dgr" => Db::PacketDgram.bit(),
            "netlink" => Db::Netlink.bit(),
            _ => return None,
        })
    }
}

/// One end of a socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Addr {
    /// An IPv4 or IPv6 address and port.
    Inet { ip: IpAddr, port: u16 },
    /// A unix socket name: a path, `@name` for an abstract name, or none.
    Unix(Option<String>),
    /// A packet socket's protocol (host order) and interface index.
    Packet { proto: u16, ifindex: u32 },
    /// A netlink protocol and port id.
    Netlink { proto: u8, portid: u32 },
    /// No address: printed as `*`.
    None,
}

/// A process holding a socket: its command name, pid and file descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub pid: u32,
    pub fd: u32,
}

/// The fields of struct tcp_info that ss prints. Fields the running kernel
/// does not report are zero.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TcpInfo {
    pub state: u8,
    pub ca_state: u8,
    pub retransmits: u8,
    pub probes: u8,
    pub backoff: u8,
    pub options: u8,
    pub snd_wscale: u8,
    pub rcv_wscale: u8,
    pub app_limited: bool,
    pub rto: u32,
    pub ato: u32,
    pub snd_mss: u32,
    pub rcv_mss: u32,
    pub unacked: u32,
    pub sacked: u32,
    pub lost: u32,
    pub retrans: u32,
    pub fackets: u32,
    pub last_data_sent: u32,
    pub last_ack_sent: u32,
    pub last_data_recv: u32,
    pub last_ack_recv: u32,
    pub pmtu: u32,
    pub rcv_ssthresh: u32,
    pub rtt: u32,
    pub rttvar: u32,
    pub snd_ssthresh: u32,
    pub snd_cwnd: u32,
    pub advmss: u32,
    pub reordering: u32,
    pub rcv_rtt: u32,
    pub rcv_space: u32,
    pub total_retrans: u32,
    pub pacing_rate: u64,
    pub max_pacing_rate: u64,
    pub bytes_acked: u64,
    pub bytes_received: u64,
    pub segs_out: u32,
    pub segs_in: u32,
    pub notsent_bytes: u32,
    pub min_rtt: u32,
    pub data_segs_in: u32,
    pub data_segs_out: u32,
    pub delivery_rate: u64,
    pub busy_time: u64,
    pub rwnd_limited: u64,
    pub sndbuf_limited: u64,
    pub delivered: u32,
    pub delivered_ce: u32,
    pub bytes_sent: u64,
    pub bytes_retrans: u64,
    pub dsack_dups: u32,
    pub reord_seen: u32,
    pub rcv_ooopack: u32,
    pub snd_wnd: u32,
    pub rcv_wnd: u32,
    pub rehash: u32,
    pub total_rto: u16,
    pub total_rto_recoveries: u16,
    pub total_rto_time: u32,
}

/// Packet socket details from PACKET_DIAG_INFO.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PacketInfo {
    pub version: u32,
    pub reserve: u32,
    pub copy_thresh: u32,
    pub tstamp: u32,
    pub flags: u32,
}

/// One socket, from netlink or /proc.
#[derive(Clone, Debug, PartialEq)]
pub struct Socket {
    pub db: Db,
    pub state: u8,
    pub rq: u32,
    pub sq: u32,
    pub local: Addr,
    pub peer: Addr,
    /// The interface a socket is bound to, 0 for none.
    pub ifindex: u32,
    pub inode: u32,
    /// The peer's inode, for unix sockets.
    pub peer_inode: u32,
    pub uid: Option<u32>,
    pub cookie: u64,
    pub timer: u8,
    pub retrans: u8,
    pub expires: u32,
    pub v6only: Option<bool>,
    pub shutdown: Option<u8>,
    pub cgroup_id: Option<u64>,
    pub mark: Option<u32>,
    pub tcp_info: Option<TcpInfo>,
    pub cong: Option<String>,
    pub ulp: Option<String>,
    pub skmem: Option<Vec<u32>>,
    pub meminfo: Option<[u32; 4]>,
    /// The bound file's inode and device, for unix sockets.
    pub vfs: Option<(u32, u32)>,
    /// Pending connections on a listening unix socket.
    pub icons: Option<Vec<u32>>,
    pub packet: Option<PacketInfo>,
    pub nl_groups: Option<u32>,
    /// For SCTP: an association of the socket printed above it.
    pub sctp_assoc: bool,
    /// SCTP local and peer address lists.
    pub sctp_locals: Vec<IpAddr>,
    pub sctp_peers: Vec<IpAddr>,
    /// The raw netlink message, kept for -D.
    pub raw: Vec<u8>,
}

impl Socket {
    /// A socket with only its table, state and addresses set.
    pub fn new(db: Db, state: u8, local: Addr, peer: Addr) -> Socket {
        Socket {
            db,
            state,
            rq: 0,
            sq: 0,
            local,
            peer,
            ifindex: 0,
            inode: 0,
            peer_inode: 0,
            uid: None,
            cookie: 0,
            timer: 0,
            retrans: 0,
            expires: 0,
            v6only: None,
            shutdown: None,
            cgroup_id: None,
            mark: None,
            tcp_info: None,
            cong: None,
            ulp: None,
            skmem: None,
            meminfo: None,
            vfs: None,
            icons: None,
            packet: None,
            nl_groups: None,
            sctp_assoc: false,
            sctp_locals: Vec::new(),
            sctp_peers: Vec::new(),
            raw: Vec::new(),
        }
    }

    /// The Netid column: "icmp6" for raw ICMPv6 sockets, as ss prints it.
    pub fn netid(&self) -> &'static str {
        if self.db == Db::Raw
            && let Addr::Inet {
                ip: IpAddr::V6(_),
                port: 58,
            } = self.local
        {
            return "icmp6";
        }
        self.db.netid()
    }

    /// The local port, for inet sockets.
    pub fn lport(&self) -> Option<u16> {
        match self.local {
            Addr::Inet { port, .. } => Some(port),
            _ => None,
        }
    }

    /// The peer port, for inet sockets.
    pub fn rport(&self) -> Option<u16> {
        match self.peer {
            Addr::Inet { port, .. } => Some(port),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_names_and_sets() {
        assert_eq!(state::name(state::ESTABLISHED), "ESTAB");
        assert_eq!(state::name(state::CLOSE), "UNCONN");
        assert_eq!(state::name(99), "UNKNOWN");
        assert_eq!(state::parse("LISTENING"), Some(1 << state::LISTEN));
        assert_eq!(state::parse("connected"), Some(state::CONN));
        assert_eq!(state::CONN & (1 << state::LISTEN), 0);
        assert_ne!(state::CONN & (1 << state::ESTABLISHED), 0);
        assert_eq!(state::parse("bucket").unwrap().count_ones(), 2);
        assert_eq!(state::parse("big").unwrap() & (1 << state::TIME_WAIT), 0);
        assert_eq!(
            state::parse("synchronized").unwrap() & (1 << state::SYN_SENT),
            0
        );
        assert_eq!(state::parse("nope"), None);
        for w in [
            "syn-sent",
            "syn-recv",
            "fin-wait-1",
            "fin-wait-2",
            "time-wait",
            "closed",
            "close-wait",
            "last-ack",
            "closing",
            "bound-inactive",
            "all",
        ] {
            assert!(state::parse(w).is_some(), "{w}");
        }
    }

    #[test]
    fn tables() {
        assert_eq!(Db::parse_query("unix"), Some(Db::UNIX_MASK));
        assert_eq!(Db::parse_query("all").unwrap() & Db::PACKET_MASK, 0);
        assert_eq!(Db::parse_query("bogus"), None);
        for db in Db::ALL {
            assert_ne!(db.bit() & Db::MASK, 0);
            assert!(!db.netid().is_empty());
            assert_ne!(db.default_states(), 0);
            assert_ne!(db.families(), 0);
        }
        assert!(Db::Tcp.is_inet());
        assert!(!Db::UnixStream.is_inet());
        assert_eq!(Db::Udp.service_proto(), "udp");
        assert_eq!(family::parse("link"), Some(family::PACKET));
        assert_eq!(family::parse("x"), None);
        assert_eq!(family::default_dbs(family::UNIX), Db::UNIX_MASK);
        assert_eq!(family::default_states(family::PACKET), 1 << state::CLOSE);
    }

    #[test]
    fn icmp6_netid() {
        let s = Socket::new(
            Db::Raw,
            state::CLOSE,
            Addr::Inet {
                ip: "::".parse().unwrap(),
                port: 58,
            },
            Addr::None,
        );
        assert_eq!(s.netid(), "icmp6");
        assert_eq!(s.lport(), Some(58));
        assert_eq!(s.rport(), None);
    }
}
