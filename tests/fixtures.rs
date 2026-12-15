//! Decoding of sock_diag replies captured from a running kernel
//! (tests/fixtures/*.bin): a TCP listener on 127.0.0.1 with one connection,
//! a UDP socket on [::1], an abstract unix listener with a pending
//! connection, two packet sockets and netlink sockets.

use std::path::PathBuf;

use ss_rs::args::Options;
use ss_rs::diag;
use ss_rs::format::{self, Names, Show};
use ss_rs::netlink;
use ss_rs::sock::{Addr, Db, Socket, state};
use ss_rs::ss;

fn decode(bytes: &[u8], f: impl Fn(&[u8]) -> Option<Socket>) -> Vec<Socket> {
    netlink::messages(bytes)
        .unwrap()
        .iter()
        .map(|m| {
            assert_eq!(m.ty, netlink::SOCK_DIAG_BY_FAMILY);
            assert_eq!(m.flags & netlink::NLM_F_MULTI, netlink::NLM_F_MULTI);
            f(m.raw).unwrap()
        })
        .collect()
}

fn tcp() -> Vec<Socket> {
    decode(include_bytes!("fixtures/tcp4.bin"), |m| {
        diag::decode_inet(m, Db::Tcp)
    })
}

fn inet(ip: &str, port: u16) -> Addr {
    Addr::Inet {
        ip: ip.parse().unwrap(),
        port,
    }
}

#[test]
fn tcp_listener_and_connection() {
    let v = tcp();
    assert_eq!(v.len(), 3);
    let l = &v[0];
    assert_eq!(l.state, state::LISTEN);
    assert_eq!(l.local, inet("127.0.0.1", 35089));
    assert_eq!(l.peer, inet("0.0.0.0", 0));
    assert_eq!((l.rq, l.sq), (0, 128));
    assert_eq!(l.uid, Some(1000));
    assert_eq!(l.inode, 72804577);
    assert_eq!(l.cookie, 20908);
    assert_eq!(l.shutdown, Some(0));
    assert_eq!(l.cong.as_deref(), Some("cubic"));
    assert_eq!(l.skmem.as_ref().map(Vec::len), Some(9));
    let ti = l.tcp_info.as_ref().unwrap();
    assert_eq!(ti.state, state::LISTEN);
    assert_eq!(ti.snd_cwnd, 10);

    let server = &v[1];
    assert_eq!(server.state, state::ESTABLISHED);
    assert_eq!(server.peer, inet("127.0.0.1", 51712));
    let ti = server.tcp_info.as_ref().unwrap();
    assert_eq!(ti.options, 7);
    assert_eq!((ti.snd_wscale, ti.rcv_wscale), (10, 10));
    assert_eq!(ti.rto, 200_000);
    assert_eq!((ti.rtt, ti.rttvar), (21, 10));
    assert_eq!(ti.snd_mss, 32768);
    assert_eq!(ti.pmtu, 65535);
    assert!(ti.app_limited);

    let client = &v[2];
    assert_eq!(client.local, inet("127.0.0.1", 51712));
    assert_eq!(client.tcp_info.as_ref().unwrap().bytes_acked, 1);
}

#[test]
fn tcp_info_text() {
    let v = tcp();
    let show = Show {
        numeric: true,
        extended: true,
        info: true,
        ..Show::default()
    };
    let s = &v[1];
    let text = format::tcp_info(s.tcp_info.as_ref().unwrap(), s, &show);
    assert!(
        text.starts_with(
            " ts sack cubic wscale:10,10 rto:200 rtt:0.021/0.01 mss:32768 pmtu:65535 rcvmss:536 advmss:65483 cwnd:10"
        ),
        "{text}"
    );
    assert!(text.contains(" send 124830476190bps"), "{text}");
    assert!(text.contains(" pacing_rate 249660952376bps"), "{text}");
    let listen = format::tcp_info(v[0].tcp_info.as_ref().unwrap(), &v[0], &show);
    assert_eq!(listen, " cubic cwnd:10");
}

#[test]
fn tcp_table() {
    let o = Options {
        dbs: Db::Tcp.bit(),
        states: state::ALL,
        show: Show {
            numeric: true,
            ..Show::default()
        },
        ..Options::default()
    };
    let mut names = Names::new(PathBuf::from("/proc"));
    assert_eq!(
        ss::table(&o, &tcp(), &mut names, None),
        "State  Recv-Q Send-Q Local Address:Port  Peer Address:Port \n\
         LISTEN 0      128        127.0.0.1:35089      0.0.0.0:*    \n\
         ESTAB  0      0          127.0.0.1:35089    127.0.0.1:51712\n\
         ESTAB  0      0          127.0.0.1:51712    127.0.0.1:35089\n"
    );
}

#[test]
fn udp6() {
    let v = decode(include_bytes!("fixtures/udp6.bin"), |m| {
        diag::decode_inet(m, Db::Udp)
    });
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].state, state::CLOSE);
    assert_eq!(v[0].local, inet("::1", 41433));
    assert_eq!(v[0].peer, inet("::", 0));
    assert_eq!(v[0].v6only, Some(true));
    assert!(v[0].tcp_info.is_none());
    let mut names = Names::new(PathBuf::from("/proc"));
    let show = Show {
        numeric: true,
        ..Show::default()
    };
    assert_eq!(
        format::endpoint(&v[0], true, &show, &mut names),
        ("[::]:".to_string(), "*".to_string())
    );
}

#[test]
fn unix_listener() {
    let v = decode(include_bytes!("fixtures/unix.bin"), diag::decode_unix);
    assert_eq!(v.len(), 1);
    let s = &v[0];
    assert_eq!(s.db, Db::UnixStream);
    assert_eq!(s.state, state::LISTEN);
    assert_eq!(s.local, Addr::Unix(Some("@ss-rs-fixture".into())));
    assert_eq!((s.rq, s.sq), (1, 4096));
    assert_eq!(s.inode, 72804581);
    assert_eq!(s.icons, Some(vec![72804582]));
    assert_eq!(s.vfs, None);
}

#[test]
fn packet_sockets() {
    let v = decode(include_bytes!("fixtures/packet.bin"), diag::decode_packet);
    assert_eq!(v.len(), 2);
    assert_eq!(v[1].db, Db::PacketDgram);
    assert_eq!(
        v[1].local,
        Addr::Packet {
            proto: 0x0806,
            ifindex: 2
        }
    );
    assert_eq!(v[1].packet.as_ref().unwrap().flags, 1);
    assert_eq!(v[1].uid, Some(0));
    assert_eq!(v[0].inode, 12580);
}

#[test]
fn netlink_sockets() {
    let v = decode(include_bytes!("fixtures/netlink.bin"), diag::decode_netlink);
    assert!(!v.is_empty());
    assert!(
        v.iter()
            .all(|s| s.db == Db::Netlink && s.state == state::CLOSE)
    );
    assert!(v.iter().any(|s| matches!(
        s.local,
        Addr::Netlink {
            proto: 0,
            portid: 0
        }
    )));
}

#[test]
fn truncated_messages() {
    let b = include_bytes!("fixtures/tcp4.bin");
    assert!(netlink::messages(&b[..b.len() - 8]).is_err());
    let first = &netlink::messages(b).unwrap()[0];
    assert!(diag::decode_inet(&first.raw[..60], Db::Tcp).is_none());
    assert!(diag::decode_unix(&first.raw[..20]).is_none());
}
