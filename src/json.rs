//! --json output: an array of sockets, or the -s counters.

use serde_json::{Map, Value, json};

use crate::args::Options;
use crate::format::{self, Names};
use crate::proc::SockStat;
use crate::sock::{Addr, Socket, TcpInfo, state};

fn endpoint(s: &Socket, peer: bool, names: &mut Names) -> Value {
    let a = if peer { &s.peer } else { &s.local };
    match a {
        Addr::Inet { ip, port } => {
            let mut m = Map::new();
            m.insert("address".into(), json!(ip.to_string()));
            m.insert("port".into(), json!(port));
            if !peer && s.ifindex != 0 {
                m.insert("interface".into(), json!(names.ifname(s.ifindex)));
            }
            Value::Object(m)
        }
        Addr::Unix(name) => json!({
            "path": name,
            "inode": if peer { s.peer_inode } else { s.inode },
        }),
        Addr::Packet { proto, ifindex } => json!({
            "protocol": proto,
            "protocol_name": format::ether_proto(*proto),
            "interface": if *ifindex == 0 { None } else { names.ifname(*ifindex) },
        }),
        Addr::Netlink { proto, portid } => json!({
            "protocol": proto,
            "protocol_name": format::netlink_proto(*proto),
            "port_id": *portid as i32,
        }),
        Addr::None => Value::Null,
    }
}

fn tcp_info(t: &TcpInfo) -> Value {
    json!({
        "options": t.options,
        "snd_wscale": t.snd_wscale,
        "rcv_wscale": t.rcv_wscale,
        "rto_ms": t.rto as f64 / 1000.0,
        "ato_ms": t.ato as f64 / 1000.0,
        "rtt_ms": t.rtt as f64 / 1000.0,
        "rttvar_ms": t.rttvar as f64 / 1000.0,
        "min_rtt_ms": t.min_rtt as f64 / 1000.0,
        "mss": t.snd_mss,
        "rcv_mss": t.rcv_mss,
        "advmss": t.advmss,
        "pmtu": t.pmtu,
        "cwnd": t.snd_cwnd,
        "ssthresh": t.snd_ssthresh,
        "bytes_sent": t.bytes_sent,
        "bytes_retrans": t.bytes_retrans,
        "bytes_acked": t.bytes_acked,
        "bytes_received": t.bytes_received,
        "segs_out": t.segs_out,
        "segs_in": t.segs_in,
        "data_segs_out": t.data_segs_out,
        "data_segs_in": t.data_segs_in,
        "pacing_rate": t.pacing_rate,
        "delivery_rate": t.delivery_rate,
        "delivered": t.delivered,
        "app_limited": t.app_limited,
        "last_send_ms": t.last_data_sent,
        "last_recv_ms": t.last_data_recv,
        "last_ack_ms": t.last_ack_recv,
        "unacked": t.unacked,
        "retrans": t.retrans,
        "total_retrans": t.total_retrans,
        "lost": t.lost,
        "reordering": t.reordering,
        "rcv_space": t.rcv_space,
        "rcv_ssthresh": t.rcv_ssthresh,
        "notsent": t.notsent_bytes,
        "snd_wnd": t.snd_wnd,
        "rcv_wnd": t.rcv_wnd,
    })
}

/// One socket as a JSON object.
pub fn socket(o: &Options, s: &Socket, names: &mut Names) -> Value {
    let mut m = Map::new();
    m.insert("netid".into(), json!(s.netid()));
    m.insert(
        "state".into(),
        json!(if s.sctp_assoc {
            format::sctp_state(s.state)
        } else {
            state::name(s.state)
        }),
    );
    m.insert("recv_q".into(), json!(s.rq));
    m.insert("send_q".into(), json!(s.sq));
    m.insert("local".into(), endpoint(s, false, names));
    m.insert("peer".into(), endpoint(s, true, names));
    m.insert("inode".into(), json!(s.inode));
    if let Some(uid) = s.uid {
        m.insert("uid".into(), json!(uid));
    }
    if s.cookie != 0 {
        m.insert("cookie".into(), json!(format!("{:x}", s.cookie)));
    }
    if o.show.processes {
        let users: Vec<Value> = names
            .users(s.inode)
            .iter()
            .map(|u| json!({"name": u.name, "pid": u.pid, "fd": u.fd}))
            .collect();
        m.insert("users".into(), Value::Array(users));
    }
    if s.timer != 0 {
        let name = ["off", "on", "keepalive", "timewait", "persist"]
            .get(s.timer as usize)
            .copied()
            .unwrap_or("unknown");
        m.insert(
            "timer".into(),
            json!({
                "name": name,
                "expires_ms": s.expires,
                "retrans": s.retrans,
            }),
        );
    }
    if let Some(id) = s.cgroup_id {
        m.insert("cgroup".into(), json!(names.cgroup(id)));
    }
    if let Some(v) = s.v6only {
        m.insert("v6only".into(), json!(v));
    }
    if let Some(sd) = s.shutdown {
        m.insert("shutdown".into(), json!(sd));
    }
    if let Some(sk) = &s.skmem {
        let keys = [
            "rmem_alloc",
            "rcvbuf",
            "wmem_alloc",
            "sndbuf",
            "fwd_alloc",
            "wmem_queued",
            "optmem",
            "backlog",
            "drops",
        ];
        let mem: Map<String, Value> = keys
            .iter()
            .zip(sk)
            .map(|(k, v)| (k.to_string(), json!(v)))
            .collect();
        m.insert("skmem".into(), Value::Object(mem));
    }
    if let Some(c) = &s.cong {
        m.insert("congestion".into(), json!(c));
    }
    if let Some(t) = &s.tcp_info {
        m.insert("tcp_info".into(), tcp_info(t));
    }
    Value::Object(m)
}

/// The socket list.
pub fn sockets(o: &Options, socks: &[Socket], names: &mut Names) -> Value {
    Value::Array(socks.iter().map(|s| socket(o, s, names)).collect())
}

/// The -s counters.
pub fn summary(s: &SockStat) -> Value {
    let t = |a: u32, b: u32| json!({"total": a + b, "ip": a, "ipv6": b});
    json!({
        "total": s.sockets,
        "tcp": {
            "total": s.tcp_alloc + s.tcp_tw,
            "estab": s.tcp_estab,
            "closed": s.tcp_alloc.saturating_sub((s.tcp_inuse + s.tcp6_inuse).saturating_sub(s.tcp_tw)),
            "orphaned": s.tcp_orphan,
            "timewait": s.tcp_tw,
        },
        "transport": {
            "raw": t(s.raw, s.raw6),
            "udp": t(s.udp, s.udp6),
            "tcp": t(s.tcp_inuse, s.tcp6_inuse),
            "inet": t(s.raw + s.udp + s.tcp_inuse, s.raw6 + s.udp6 + s.tcp6_inuse),
            "frag": t(s.frag, s.frag6),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sock::Db;
    use std::path::PathBuf;

    #[test]
    fn socket_object() {
        let mut names = Names::new(PathBuf::from("/proc"));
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
        s.cookie = 0x10;
        s.timer = 2;
        s.v6only = Some(false);
        s.shutdown = Some(0);
        s.skmem = Some(vec![1; 9]);
        s.cong = Some("cubic".into());
        s.tcp_info = Some(TcpInfo::default());
        s.cgroup_id = Some(1);
        s.ifindex = 1;
        let mut o = Options::default();
        o.show.processes = true;
        let v = socket(&o, &s, &mut names);
        assert_eq!(v["netid"], "tcp");
        assert_eq!(v["state"], "ESTAB");
        assert_eq!(v["local"]["port"], 1);
        assert_eq!(v["local"]["interface"], "lo");
        assert_eq!(v["cookie"], "10");
        assert_eq!(v["timer"]["name"], "keepalive");
        assert_eq!(v["skmem"]["drops"], 1);
        assert_eq!(v["users"], json!([]));
        assert!(v["tcp_info"].is_object());
        s.sctp_assoc = true;
        s.state = 3;
        assert_eq!(socket(&o, &s, &mut names)["state"], "ESTAB");
        let arr = sockets(&o, &[s], &mut names);
        assert_eq!(arr.as_array().unwrap().len(), 1);
    }

    #[test]
    fn other_addresses() {
        let mut names = Names::new(PathBuf::from("/proc"));
        let mut s = Socket::new(
            Db::UnixStream,
            state::LISTEN,
            Addr::Unix(Some("/x".into())),
            Addr::None,
        );
        assert_eq!(endpoint(&s, false, &mut names)["path"], "/x");
        assert_eq!(endpoint(&s, true, &mut names), Value::Null);
        s.local = Addr::Packet {
            proto: 0x0806,
            ifindex: 0,
        };
        assert_eq!(endpoint(&s, false, &mut names)["protocol_name"], "arp");
        s.local = Addr::Netlink {
            proto: 0,
            portid: u32::MAX,
        };
        assert_eq!(endpoint(&s, false, &mut names)["port_id"], -1);
    }

    #[test]
    fn summary_object() {
        let s = SockStat {
            tcp_alloc: 4,
            tcp_tw: 1,
            tcp_inuse: 2,
            udp: 1,
            ..SockStat::default()
        };
        let v = summary(&s);
        assert_eq!(v["tcp"]["total"], 5);
        assert_eq!(v["tcp"]["closed"], 3);
        assert_eq!(v["transport"]["inet"]["total"], 3);
    }
}
