//! sock_diag requests and replies: inet_diag (TCP, UDP, raw, SCTP, MPTCP),
//! unix_diag, packet_diag and netlink_diag. The layouts follow the kernel's
//! uapi headers (linux/inet_diag.h, unix_diag.h, packet_diag.h,
//! netlink_diag.h, tcp.h).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::netlink::{HDR_LEN, attr, attrs, u16_at, u32_at, u64_at};
use crate::sock::{Addr, Db, PacketInfo, Socket, TcpInfo, state};

pub const AF_UNIX: u8 = 1;
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;
pub const AF_NETLINK: u8 = 16;
pub const AF_PACKET: u8 = 17;

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_SCTP: u8 = 132;
pub const IPPROTO_RAW: u8 = 255;
pub const IPPROTO_MPTCP: u32 = 262;

/// inet_diag attributes.
pub mod inet_attr {
    pub const MEMINFO: u16 = 1;
    pub const INFO: u16 = 2;
    pub const CONG: u16 = 4;
    pub const TOS: u16 = 5;
    pub const TCLASS: u16 = 6;
    pub const SKMEMINFO: u16 = 7;
    pub const SHUTDOWN: u16 = 8;
    pub const SKV6ONLY: u16 = 11;
    pub const LOCALS: u16 = 12;
    pub const PEERS: u16 = 13;
    pub const MARK: u16 = 15;
    pub const ULP_INFO: u16 = 19;
    pub const CGROUP_ID: u16 = 21;
}

/// Request attributes.
pub const INET_DIAG_REQ_BYTECODE: u16 = 1;
pub const INET_DIAG_REQ_PROTOCOL: u16 = 3;

/// Bytecode op: is the local port auto-assigned.
pub const INET_DIAG_BC_AUTO: u8 = 6;

/// The idiag_ext bit asking for an attribute.
pub fn ext_bit(attr: u16) -> u8 {
    1 << (attr - 1)
}

/// What to ask the kernel for besides the basic message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Want {
    pub info: bool,
    pub mem: bool,
}

/// An inet_diag_req_v2 dump request for one family and protocol, with
/// optional filter bytecode.
pub fn inet_request(family: u8, db: Db, states: u32, want: Want, bytecode: &[u8]) -> Vec<u8> {
    let mut ext = 0u8;
    if want.info {
        ext |= ext_bit(inet_attr::INFO) | ext_bit(inet_attr::CONG);
    }
    if want.mem {
        ext |= ext_bit(inet_attr::MEMINFO) | ext_bit(inet_attr::SKMEMINFO);
    }
    let (proto, raw_proto) = match db {
        Db::Udp => (IPPROTO_UDP, 0),
        Db::Raw => (IPPROTO_RAW, IPPROTO_RAW),
        Db::Sctp => (IPPROTO_SCTP, 0),
        _ => (IPPROTO_TCP, 0),
    };
    let mut states = states;
    if db == Db::Tcp && states & (1 << state::SYN_RECV) != 0 {
        states |= 1 << state::NEW_SYN_RECV;
    }
    let mut b = vec![family, proto, ext, raw_proto];
    b.extend_from_slice(&states.to_ne_bytes());
    b.resize(56, 0);
    if !bytecode.is_empty() {
        b.extend(attr(INET_DIAG_REQ_BYTECODE, bytecode));
    }
    if db == Db::Mptcp {
        b.extend(attr(INET_DIAG_REQ_PROTOCOL, &IPPROTO_MPTCP.to_ne_bytes()));
    }
    b
}

/// Bytecode that accepts sockets whose local port was auto-assigned.
pub fn autobound_bytecode() -> Vec<u8> {
    // One op: { code, yes, no }. "yes" jumps to the end (accept), "no"
    // jumps past it (reject).
    let mut b = vec![INET_DIAG_BC_AUTO, 4];
    b.extend_from_slice(&8u16.to_ne_bytes());
    b
}

pub const UDIAG_SHOW_NAME: u32 = 0x01;
pub const UDIAG_SHOW_VFS: u32 = 0x02;
pub const UDIAG_SHOW_PEER: u32 = 0x04;
pub const UDIAG_SHOW_ICONS: u32 = 0x08;
pub const UDIAG_SHOW_RQLEN: u32 = 0x10;
pub const UDIAG_SHOW_MEMINFO: u32 = 0x20;

/// A unix_diag_req dump request.
pub fn unix_request(states: u32, want: Want) -> Vec<u8> {
    let mut show =
        UDIAG_SHOW_NAME | UDIAG_SHOW_VFS | UDIAG_SHOW_PEER | UDIAG_SHOW_ICONS | UDIAG_SHOW_RQLEN;
    if want.mem {
        show |= UDIAG_SHOW_MEMINFO;
    }
    let mut b = vec![AF_UNIX, 0, 0, 0];
    b.extend_from_slice(&states.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    b.extend_from_slice(&show.to_ne_bytes());
    b.extend_from_slice(&[0xff; 8]);
    b
}

pub const PACKET_SHOW_INFO: u32 = 0x01;
pub const PACKET_SHOW_MEMINFO: u32 = 0x10;

/// A packet_diag_req dump request.
pub fn packet_request() -> Vec<u8> {
    let mut b = vec![AF_PACKET, 0, 0, 0];
    b.extend_from_slice(&0u32.to_ne_bytes());
    b.extend_from_slice(&(PACKET_SHOW_INFO | PACKET_SHOW_MEMINFO).to_ne_bytes());
    b.extend_from_slice(&[0xff; 8]);
    b
}

pub const NDIAG_PROTO_ALL: u8 = 255;
pub const NDIAG_SHOW_MEMINFO: u32 = 0x01;
pub const NDIAG_SHOW_GROUPS: u32 = 0x02;

/// A netlink_diag_req dump request for every netlink protocol.
pub fn netlink_request() -> Vec<u8> {
    let mut b = vec![AF_NETLINK, NDIAG_PROTO_ALL, 0, 0];
    b.extend_from_slice(&0u32.to_ne_bytes());
    b.extend_from_slice(&(NDIAG_SHOW_MEMINFO | NDIAG_SHOW_GROUPS).to_ne_bytes());
    b.extend_from_slice(&[0xff; 8]);
    b
}

fn ip_at(b: &[u8], off: usize, family: u8) -> IpAddr {
    if family == AF_INET6 {
        let mut a = [0u8; 16];
        if let Some(s) = b.get(off..off + 16) {
            a.copy_from_slice(s);
        }
        IpAddr::V6(Ipv6Addr::from(a))
    } else {
        let mut a = [0u8; 4];
        if let Some(s) = b.get(off..off + 4) {
            a.copy_from_slice(s);
        }
        IpAddr::V4(Ipv4Addr::from(a))
    }
}

fn be16_at(b: &[u8], off: usize) -> u16 {
    b.get(off..off + 2)
        .map(|s| u16::from_be_bytes([s[0], s[1]]))
        .unwrap_or(0)
}

fn u32s(b: &[u8]) -> Vec<u32> {
    b.as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_ne_bytes(*c))
        .collect()
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Addresses from an INET_DIAG_LOCALS or PEERS attribute: an array of
/// struct sockaddr_storage.
fn sockaddrs(b: &[u8]) -> Vec<IpAddr> {
    b.chunks(128)
        .filter_map(|c| match u16_at(c, 0) {
            2 => Some(ip_at(c, 4, AF_INET)),
            10 => Some(ip_at(c, 8, AF_INET6)),
            _ => None,
        })
        .collect()
}

/// Decodes struct tcp_info. Shorter structs from older kernels leave the
/// newer fields zero.
pub fn tcp_info(b: &[u8]) -> TcpInfo {
    let u8_at = |o: usize| b.get(o).copied().unwrap_or(0);
    let w = u8_at(6);
    TcpInfo {
        state: u8_at(0),
        ca_state: u8_at(1),
        retransmits: u8_at(2),
        probes: u8_at(3),
        backoff: u8_at(4),
        options: u8_at(5),
        snd_wscale: w & 0x0f,
        rcv_wscale: w >> 4,
        app_limited: u8_at(7) & 1 != 0,
        rto: u32_at(b, 8),
        ato: u32_at(b, 12),
        snd_mss: u32_at(b, 16),
        rcv_mss: u32_at(b, 20),
        unacked: u32_at(b, 24),
        sacked: u32_at(b, 28),
        lost: u32_at(b, 32),
        retrans: u32_at(b, 36),
        fackets: u32_at(b, 40),
        last_data_sent: u32_at(b, 44),
        last_ack_sent: u32_at(b, 48),
        last_data_recv: u32_at(b, 52),
        last_ack_recv: u32_at(b, 56),
        pmtu: u32_at(b, 60),
        rcv_ssthresh: u32_at(b, 64),
        rtt: u32_at(b, 68),
        rttvar: u32_at(b, 72),
        snd_ssthresh: u32_at(b, 76),
        snd_cwnd: u32_at(b, 80),
        advmss: u32_at(b, 84),
        reordering: u32_at(b, 88),
        rcv_rtt: u32_at(b, 92),
        rcv_space: u32_at(b, 96),
        total_retrans: u32_at(b, 100),
        pacing_rate: u64_at(b, 104),
        max_pacing_rate: u64_at(b, 112),
        bytes_acked: u64_at(b, 120),
        bytes_received: u64_at(b, 128),
        segs_out: u32_at(b, 136),
        segs_in: u32_at(b, 140),
        notsent_bytes: u32_at(b, 144),
        min_rtt: u32_at(b, 148),
        data_segs_in: u32_at(b, 152),
        data_segs_out: u32_at(b, 156),
        delivery_rate: u64_at(b, 160),
        busy_time: u64_at(b, 168),
        rwnd_limited: u64_at(b, 176),
        sndbuf_limited: u64_at(b, 184),
        delivered: u32_at(b, 192),
        delivered_ce: u32_at(b, 196),
        bytes_sent: u64_at(b, 200),
        bytes_retrans: u64_at(b, 208),
        dsack_dups: u32_at(b, 216),
        reord_seen: u32_at(b, 220),
        rcv_ooopack: u32_at(b, 224),
        snd_wnd: u32_at(b, 228),
        rcv_wnd: u32_at(b, 232),
        rehash: u32_at(b, 236),
        total_rto: u16_at(b, 240),
        total_rto_recoveries: u16_at(b, 242),
        total_rto_time: u32_at(b, 244),
    }
}

/// Decodes an inet_diag_msg (a whole netlink message, header included).
pub fn decode_inet(msg: &[u8], db: Db) -> Option<Socket> {
    let p = msg.get(HDR_LEN..)?;
    if p.len() < 72 {
        return None;
    }
    let family = p[0];
    if family != AF_INET && family != AF_INET6 {
        return None;
    }
    let mut s = Socket::new(
        db,
        p[1],
        Addr::Inet {
            ip: ip_at(p, 8, family),
            port: be16_at(p, 4),
        },
        Addr::Inet {
            ip: ip_at(p, 24, family),
            port: be16_at(p, 6),
        },
    );
    s.timer = p[2];
    s.retrans = p[3];
    s.ifindex = u32_at(p, 40);
    s.cookie = u32_at(p, 44) as u64 | ((u32_at(p, 48) as u64) << 32);
    s.expires = u32_at(p, 52);
    s.rq = u32_at(p, 56);
    s.sq = u32_at(p, 60);
    s.uid = Some(u32_at(p, 64));
    s.inode = u32_at(p, 68);
    for (ty, d) in attrs(&p[72..]) {
        match ty {
            inet_attr::MEMINFO if d.len() >= 16 => {
                s.meminfo = Some([u32_at(d, 0), u32_at(d, 4), u32_at(d, 8), u32_at(d, 12)]);
            }
            inet_attr::INFO if matches!(db, Db::Tcp) => s.tcp_info = Some(tcp_info(d)),
            inet_attr::CONG => s.cong = Some(cstr(d)),
            inet_attr::SKMEMINFO => s.skmem = Some(u32s(d)),
            inet_attr::SHUTDOWN if !d.is_empty() => s.shutdown = Some(d[0]),
            inet_attr::SKV6ONLY if !d.is_empty() => s.v6only = Some(d[0] != 0),
            inet_attr::LOCALS => s.sctp_locals = sockaddrs(d),
            inet_attr::PEERS => s.sctp_peers = sockaddrs(d),
            inet_attr::MARK if d.len() >= 4 => s.mark = Some(u32_at(d, 0)),
            inet_attr::ULP_INFO => {
                for (t, v) in attrs(d) {
                    if t == 1 {
                        s.ulp = Some(cstr(v));
                    }
                }
            }
            inet_attr::CGROUP_ID if d.len() >= 8 => s.cgroup_id = Some(u64_at(d, 0)),
            _ => {}
        }
    }
    s.raw = msg.to_vec();
    Some(s)
}

/// Decodes a unix_diag_msg.
pub fn decode_unix(msg: &[u8]) -> Option<Socket> {
    let p = msg.get(HDR_LEN..)?;
    if p.len() < 16 || p[0] != AF_UNIX {
        return None;
    }
    let db = match p[1] {
        1 => Db::UnixStream,
        2 => Db::UnixDgram,
        5 => Db::UnixSeq,
        _ => return None,
    };
    let mut s = Socket::new(db, p[2], Addr::Unix(None), Addr::Unix(None));
    s.inode = u32_at(p, 4);
    s.cookie = u32_at(p, 8) as u64 | ((u32_at(p, 12) as u64) << 32);
    for (ty, d) in attrs(&p[16..]) {
        match ty {
            0 => {
                let name = if d.first() == Some(&0) {
                    format!("@{}", String::from_utf8_lossy(&d[1..]))
                } else {
                    cstr(d)
                };
                s.local = Addr::Unix(Some(name));
            }
            1 if d.len() >= 8 => s.vfs = Some((u32_at(d, 0), u32_at(d, 4))),
            2 if d.len() >= 4 => s.peer_inode = u32_at(d, 0),
            3 => s.icons = Some(u32s(d)),
            4 if d.len() >= 8 => {
                s.rq = u32_at(d, 0);
                s.sq = u32_at(d, 4);
            }
            5 => s.skmem = Some(u32s(d)),
            6 if !d.is_empty() => s.shutdown = Some(d[0]),
            7 if d.len() >= 4 => s.uid = Some(u32_at(d, 0)),
            _ => {}
        }
    }
    s.raw = msg.to_vec();
    Some(s)
}

/// Decodes a packet_diag_msg.
pub fn decode_packet(msg: &[u8]) -> Option<Socket> {
    let p = msg.get(HDR_LEN..)?;
    if p.len() < 16 || p[0] != AF_PACKET {
        return None;
    }
    let db = match p[1] {
        3 => Db::PacketRaw,
        2 => Db::PacketDgram,
        _ => return None,
    };
    let mut s = Socket::new(
        db,
        state::CLOSE,
        Addr::Packet {
            proto: u16_at(p, 2),
            ifindex: 0,
        },
        Addr::None,
    );
    s.inode = u32_at(p, 4);
    s.cookie = u32_at(p, 8) as u64 | ((u32_at(p, 12) as u64) << 32);
    for (ty, d) in attrs(&p[16..]) {
        match ty {
            0 if d.len() >= 24 => {
                if let Addr::Packet { ifindex, .. } = &mut s.local {
                    *ifindex = u32_at(d, 0);
                }
                s.packet = Some(PacketInfo {
                    version: u32_at(d, 4),
                    reserve: u32_at(d, 8),
                    copy_thresh: u32_at(d, 12),
                    tstamp: u32_at(d, 16),
                    flags: u32_at(d, 20),
                });
            }
            5 if d.len() >= 4 => s.uid = Some(u32_at(d, 0)),
            6 => {
                let m = u32s(d);
                s.rq = m.first().copied().unwrap_or(0);
                s.sq = m.get(2).copied().unwrap_or(0);
                s.skmem = Some(m);
            }
            _ => {}
        }
    }
    s.raw = msg.to_vec();
    Some(s)
}

/// Decodes a netlink_diag_msg.
pub fn decode_netlink(msg: &[u8]) -> Option<Socket> {
    let p = msg.get(HDR_LEN..)?;
    if p.len() < 28 || p[0] != AF_NETLINK {
        return None;
    }
    let proto = p[2];
    let dst_portid = u32_at(p, 8);
    let dst_group = u32_at(p, 12);
    let peer = if dst_portid == 0 && dst_group == 0 {
        Addr::None
    } else {
        Addr::Netlink {
            proto,
            portid: dst_portid,
        }
    };
    let mut s = Socket::new(
        Db::Netlink,
        p[3],
        Addr::Netlink {
            proto,
            portid: u32_at(p, 4),
        },
        peer,
    );
    s.inode = u32_at(p, 16);
    s.cookie = u32_at(p, 20) as u64 | ((u32_at(p, 24) as u64) << 32);
    for (ty, d) in attrs(&p[28..]) {
        match ty {
            0 => {
                let m = u32s(d);
                s.rq = m.first().copied().unwrap_or(0);
                s.sq = m.get(2).copied().unwrap_or(0);
                s.skmem = Some(m);
            }
            1 => s.nl_groups = Some(u32_at(d, 0)),
            _ => {}
        }
    }
    s.raw = msg.to_vec();
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink;

    fn wrap(payload: &[u8]) -> Vec<u8> {
        let mut m = netlink::request(1, payload);
        m[4..6].copy_from_slice(&netlink::SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        m
    }

    #[test]
    fn inet_request_layout() {
        let r = inet_request(
            AF_INET6,
            Db::Tcp,
            1 << state::SYN_RECV,
            Want {
                info: true,
                mem: true,
            },
            &[],
        );
        assert_eq!(r.len(), 56);
        assert_eq!(r[0], AF_INET6);
        assert_eq!(r[1], IPPROTO_TCP);
        assert_eq!(r[2], 0b0100_1011);
        assert_eq!(
            u32_at(&r, 4),
            (1 << state::SYN_RECV) | (1 << state::NEW_SYN_RECV)
        );
        let raw = inet_request(AF_INET, Db::Raw, 0, Want::default(), &[]);
        assert_eq!(&raw[..4], &[AF_INET, 255, 0, 255]);
        let udp = inet_request(AF_INET, Db::Udp, 2, Want::default(), &[]);
        assert_eq!(udp[1], IPPROTO_UDP);
        let sctp = inet_request(AF_INET, Db::Sctp, 2, Want::default(), &[]);
        assert_eq!(sctp[1], IPPROTO_SCTP);
    }

    #[test]
    fn mptcp_and_bytecode_attrs() {
        let r = inet_request(
            AF_INET,
            Db::Mptcp,
            2,
            Want::default(),
            &autobound_bytecode(),
        );
        let a = attrs(&r[56..]);
        assert_eq!(a.len(), 2);
        assert_eq!(a[0], (INET_DIAG_REQ_BYTECODE, &[6u8, 4, 8, 0][..]));
        assert_eq!(a[1].0, INET_DIAG_REQ_PROTOCOL);
        assert_eq!(u32_at(a[1].1, 0), 262);
    }

    #[test]
    fn other_requests() {
        let u = unix_request(
            0xff,
            Want {
                info: false,
                mem: true,
            },
        );
        assert_eq!(u.len(), 24);
        assert_eq!(u[0], AF_UNIX);
        assert_eq!(u32_at(&u, 4), 0xff);
        assert_ne!(u32_at(&u, 12) & UDIAG_SHOW_MEMINFO, 0);
        let p = packet_request();
        assert_eq!(p.len(), 20);
        assert_eq!(p[0], AF_PACKET);
        let n = netlink_request();
        assert_eq!(n.len(), 20);
        assert_eq!(&n[..2], &[AF_NETLINK, NDIAG_PROTO_ALL]);
    }

    #[test]
    fn inet_message() {
        let mut p = vec![AF_INET, state::LISTEN, 0, 0];
        p.extend_from_slice(&8080u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&[127, 0, 0, 1]);
        p.resize(72, 0);
        p[44] = 0x76;
        p[45] = 0x41;
        p[56..60].copy_from_slice(&3u32.to_ne_bytes());
        p[60..64].copy_from_slice(&128u32.to_ne_bytes());
        p[64..68].copy_from_slice(&1000u32.to_ne_bytes());
        p[68..72].copy_from_slice(&4242u32.to_ne_bytes());
        p.extend(attr(inet_attr::SHUTDOWN, &[0]));
        p.extend(attr(inet_attr::CONG, b"cubic\0"));
        p.extend(attr(inet_attr::CGROUP_ID, &77u64.to_ne_bytes()));
        p.extend(attr(inet_attr::MEMINFO, &[0; 16]));
        p.extend(attr(inet_attr::SKMEMINFO, &[0; 36]));
        p.extend(attr(inet_attr::MARK, &5u32.to_ne_bytes()));
        let ulp = attr(1, b"tls\0");
        p.extend(attr(inet_attr::ULP_INFO | 0x8000, &ulp));
        let s = decode_inet(&wrap(&p), Db::Tcp).unwrap();
        assert_eq!(
            s.local,
            Addr::Inet {
                ip: "127.0.0.1".parse().unwrap(),
                port: 8080
            }
        );
        assert_eq!(s.state, state::LISTEN);
        assert_eq!((s.rq, s.sq), (3, 128));
        assert_eq!(s.uid, Some(1000));
        assert_eq!(s.inode, 4242);
        assert_eq!(s.cookie, 0x4176);
        assert_eq!(s.shutdown, Some(0));
        assert_eq!(s.cong.as_deref(), Some("cubic"));
        assert_eq!(s.cgroup_id, Some(77));
        assert_eq!(s.skmem.as_ref().unwrap().len(), 9);
        assert_eq!(s.meminfo, Some([0; 4]));
        assert_eq!(s.mark, Some(5));
        assert_eq!(s.ulp.as_deref(), Some("tls"));
        assert!(decode_inet(&wrap(&p[..40]), Db::Tcp).is_none());
        let mut bad = p.clone();
        bad[0] = 99;
        assert!(decode_inet(&wrap(&bad), Db::Tcp).is_none());
    }

    #[test]
    fn sctp_addresses() {
        let mut v4 = vec![0u8; 128];
        v4[0] = 2;
        v4[4..8].copy_from_slice(&[127, 0, 0, 1]);
        let mut v6 = vec![0u8; 128];
        v6[0] = 10;
        v6[23] = 1;
        let mut both = v4.clone();
        both.extend(v6);
        let a = sockaddrs(&both);
        assert_eq!(
            a,
            vec![
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "::1".parse().unwrap()
            ]
        );
    }

    #[test]
    fn tcp_info_fields() {
        let mut b = vec![0u8; 248];
        b[5] = 0x07;
        b[6] = 0xa7;
        b[7] = 1;
        b[8..12].copy_from_slice(&200_000u32.to_ne_bytes());
        b[68..72].copy_from_slice(&24u32.to_ne_bytes());
        b[240..242].copy_from_slice(&3u16.to_ne_bytes());
        let t = tcp_info(&b);
        assert_eq!(t.snd_wscale, 7);
        assert_eq!(t.rcv_wscale, 10);
        assert!(t.app_limited);
        assert_eq!(t.rto, 200_000);
        assert_eq!(t.rtt, 24);
        assert_eq!(t.total_rto, 3);
        let short = tcp_info(&b[..104]);
        assert_eq!(short.pacing_rate, 0);
        assert_eq!(short.rtt, 24);
    }

    #[test]
    fn unix_message() {
        let mut p = vec![AF_UNIX, 1, state::LISTEN, 0];
        p.extend_from_slice(&99u32.to_ne_bytes());
        p.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
        p.extend(attr(0, b"\0abstract"));
        p.extend(attr(1, &[1, 0, 0, 0, 2, 0, 0, 0]));
        p.extend(attr(2, &5u32.to_ne_bytes()));
        p.extend(attr(3, &[7, 0, 0, 0, 8, 0, 0, 0]));
        p.extend(attr(4, &[0, 0, 0, 0, 5, 0, 0, 0]));
        p.extend(attr(5, &[0; 36]));
        p.extend(attr(6, &[1]));
        p.extend(attr(7, &1000u32.to_ne_bytes()));
        let s = decode_unix(&wrap(&p)).unwrap();
        assert_eq!(s.db, Db::UnixStream);
        assert_eq!(s.local, Addr::Unix(Some("@abstract".into())));
        assert_eq!(s.inode, 99);
        assert_eq!(s.vfs, Some((1, 2)));
        assert_eq!(s.peer_inode, 5);
        assert_eq!(s.icons, Some(vec![7, 8]));
        assert_eq!(s.sq, 5);
        assert_eq!(s.shutdown, Some(1));
        assert_eq!(s.uid, Some(1000));
        let mut path = vec![AF_UNIX, 2, state::CLOSE, 0];
        path.extend_from_slice(&[0; 12]);
        path.extend(attr(0, b"/run/x.sock\0"));
        let s = decode_unix(&wrap(&path)).unwrap();
        assert_eq!(s.db, Db::UnixDgram);
        assert_eq!(s.local, Addr::Unix(Some("/run/x.sock".into())));
        let mut seq = path.clone();
        seq[1] = 5;
        assert_eq!(decode_unix(&wrap(&seq)).unwrap().db, Db::UnixSeq);
        seq[1] = 9;
        assert!(decode_unix(&wrap(&seq)).is_none());
    }

    #[test]
    fn packet_and_netlink_messages() {
        let mut p = vec![AF_PACKET, 2];
        p.extend_from_slice(&0x0806u16.to_ne_bytes());
        p.extend_from_slice(&11u32.to_ne_bytes());
        p.extend_from_slice(&[0; 8]);
        let mut info = 3u32.to_ne_bytes().to_vec();
        info.extend_from_slice(&[0; 16]);
        info.extend_from_slice(&1u32.to_ne_bytes());
        p.extend(attr(0, &info));
        p.extend(attr(5, &0u32.to_ne_bytes()));
        p.extend(attr(6, &[0; 36]));
        let s = decode_packet(&wrap(&p)).unwrap();
        assert_eq!(s.db, Db::PacketDgram);
        assert_eq!(
            s.local,
            Addr::Packet {
                proto: 0x0806,
                ifindex: 3
            }
        );
        assert_eq!(s.packet.as_ref().unwrap().flags, 1);
        p[1] = 3;
        assert_eq!(decode_packet(&wrap(&p)).unwrap().db, Db::PacketRaw);
        p[1] = 1;
        assert!(decode_packet(&wrap(&p)).is_none());

        let mut n = vec![AF_NETLINK, 3, 0, state::CLOSE];
        n.extend_from_slice(&1234u32.to_ne_bytes());
        n.extend_from_slice(&0u32.to_ne_bytes());
        n.extend_from_slice(&0u32.to_ne_bytes());
        n.extend_from_slice(&55u32.to_ne_bytes());
        n.extend_from_slice(&[0; 8]);
        n.extend(attr(0, &[0; 36]));
        n.extend(attr(1, &0x555u32.to_ne_bytes()));
        let s = decode_netlink(&wrap(&n)).unwrap();
        assert_eq!(
            s.local,
            Addr::Netlink {
                proto: 0,
                portid: 1234
            }
        );
        assert_eq!(s.peer, Addr::None);
        assert_eq!(s.inode, 55);
        assert_eq!(s.nl_groups, Some(0x555));
        n[8] = 9;
        assert_eq!(
            decode_netlink(&wrap(&n)).unwrap().peer,
            Addr::Netlink {
                proto: 0,
                portid: 9
            }
        );
        assert!(decode_netlink(&wrap(&n[..10])).is_none());
    }
}
