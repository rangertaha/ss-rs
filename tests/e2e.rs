//! Runs ss-rs against sockets this test opens: a TCP listener on
//! 127.0.0.1, a connection to it, a UDP socket, a unix listener and a
//! netlink socket, and checks they are listed with the right state,
//! addresses and process.

use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixListener;
use std::process::Command;

use assert_cmd::cargo::cargo_bin;

fn ss(args: &[&str]) -> (String, i32) {
    ss_env(args, &[])
}

fn ss_env(args: &[&str], env: &[(&str, &str)]) -> (String, i32) {
    let mut c = Command::new(cargo_bin("ss-rs"));
    c.args(args);
    for (k, v) in env {
        c.env(k, v);
    }
    let o = c.output().unwrap();
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        o.status.code().unwrap_or(-1),
    )
}

fn fields(line: &str) -> Vec<&str> {
    line.split_whitespace().collect()
}

struct Fixture {
    _l: TcpListener,
    _c: TcpStream,
    _a: TcpStream,
    _u: UdpSocket,
    _x: UnixListener,
    port: u16,
    cport: u16,
    uport: u16,
    path: String,
    dir: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fixture(tag: &str) -> Fixture {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (a, _) = l.accept().unwrap();
    let u = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dir = std::env::temp_dir().join(format!("ss-rs-e2e-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("listen.sock").display().to_string();
    let x = UnixListener::bind(&path).unwrap();
    Fixture {
        port: l.local_addr().unwrap().port(),
        cport: c.local_addr().unwrap().port(),
        uport: u.local_addr().unwrap().port(),
        _l: l,
        _c: c,
        _a: a,
        _u: u,
        _x: x,
        path,
        dir,
    }
}

#[test]
fn tcp_listener_and_connection() {
    let f = fixture("tcp");
    let filter = format!("( sport = :{0} or dport = :{0} )", f.port);
    let (out, code) = ss(&["-tanp", &filter]);
    assert_eq!(code, 0);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 4, "{out}");
    assert!(lines[0].starts_with("State  Recv-Q Send-Q Local Address:Port"));
    assert!(lines[0].contains("Process"));
    let me = std::process::id();
    let listen = fields(lines[1]);
    assert_eq!(listen[0], "LISTEN");
    assert_eq!(listen[3], format!("127.0.0.1:{}", f.port));
    assert_eq!(listen[4], "0.0.0.0:*");
    assert!(listen[5].starts_with("users:((\"e2e-"), "{}", lines[1]);
    assert!(listen[5].contains(&format!("pid={me},")));
    let est: Vec<Vec<&str>> = lines[2..].iter().map(|l| fields(l)).collect();
    assert!(est.iter().all(|e| e[0] == "ESTAB"));
    assert!(est.iter().any(
        |e| e[3] == format!("127.0.0.1:{}", f.cport) && e[4] == format!("127.0.0.1:{}", f.port)
    ));
    assert!(est.iter().any(
        |e| e[3] == format!("127.0.0.1:{}", f.port) && e[4] == format!("127.0.0.1:{}", f.cport)
    ));
}

#[test]
fn states_and_listening() {
    let f = fixture("states");
    let filter = format!("( sport = :{0} or dport = :{0} )", f.port);
    let (out, _) = ss(&["-tln", &filter]);
    assert_eq!(out.lines().count(), 2, "{out}");
    let (out, _) = ss(&["-tn", &filter]);
    assert_eq!(out.lines().count(), 3, "{out}");
    let (out, _) = ss(&["-tnH", "state", "established", &filter]);
    assert_eq!(out.lines().count(), 2, "{out}");
    assert!(
        !out.contains("ESTAB"),
        "single state hides the column: {out}"
    );
    let (out, _) = ss(&["-tn", "exclude", "established", &filter]);
    assert_eq!(out.lines().count(), 2, "{out}");
    assert!(out.contains("LISTEN"));
}

#[test]
fn udp_and_unix() {
    let f = fixture("udpunix");
    let (out, _) = ss(&["-uanp", &format!("sport = :{}", f.uport)]);
    let l: Vec<&str> = out.lines().collect();
    assert_eq!(l.len(), 2, "{out}");
    let u = fields(l[1]);
    assert_eq!(u[0], "UNCONN");
    assert_eq!(u[3], format!("127.0.0.1:{}", f.uport));
    assert!(u[5].contains(&format!("pid={}", std::process::id())));

    let (out, _) = ss(&["-xlp", &format!("src {}", f.path)]);
    let l: Vec<&str> = out.lines().collect();
    assert_eq!(l.len(), 2, "{out}");
    let x = fields(l[1]);
    assert_eq!(x[0], "u_str");
    assert_eq!(x[1], "LISTEN");
    assert_eq!(x[4], f.path);
    assert_eq!(x[6], "*");
    assert!(x[8].contains(&format!("pid={}", std::process::id())));
}

#[test]
fn proc_fallback() {
    let f = fixture("proc");
    let filter = format!(
        "( sport = :{0} or dport = :{0} or sport = :{1} )",
        f.port, f.uport
    );
    let (out, code) = ss_env(&["-tuanp", &filter], &[("PROC_ROOT", "/proc")]);
    assert_eq!(code, 0);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 5, "{out}");
    assert!(lines[1].starts_with("udp   UNCONN"), "{out}");
    assert!(lines.iter().any(|l| l.starts_with("tcp   LISTEN")));
    assert!(lines.iter().filter(|l| l.contains("ESTAB")).count() == 2);
    assert!(out.contains(&format!("pid={}", std::process::id())));
    let (out, _) = ss_env(
        &["-xl", &format!("src {}", f.path)],
        &[("PROC_ROOT", "/proc")],
    );
    assert!(out.contains(&f.path), "{out}");
}

#[test]
fn details() {
    let f = fixture("details");
    let filter = format!("sport = :{}", f.port);
    let (out, _) = ss(&["-tnleimo", &filter]);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert!(lines[1].contains(" uid:"), "{out}");
    assert!(lines[1].contains(" ino:"));
    assert!(lines[1].ends_with("<->"));
    assert!(lines[2].starts_with("\t skmem:(r0,rb"));
    let (out, _) = ss(&["-tnleimO", &filter]);
    assert_eq!(out.lines().count(), 2);
    let (out, _) = ss_env(&["-tnl", &filter], &[("COLUMNS", "100")]);
    assert!(out.lines().all(|l| l.len() == 100), "{out}");
    let (out, _) = ss(&["-tnliQ", "-H", &filter]);
    assert!(out.starts_with("LISTEN 127.0.0.1:"), "{out}");
    let (out, _) = ss(&["-tnl", "--json", &filter]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v[0]["netid"], "tcp");
    assert_eq!(v[0]["state"], "LISTEN");
    assert_eq!(v[0]["local"]["port"], f.port);
    assert!(v[0]["tcp_info"].is_object());
    let (out, _) = ss(&["-tnap", "--json", &filter]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v[0]["users"][0]["pid"], std::process::id());
}

#[test]
fn summary_and_dump() {
    let (out, code) = ss(&["-s"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("Total: "));
    assert!(out.contains("Transport Total     IP        IPv6\n"));
    let (out, _) = ss(&["-s", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(v["tcp"]["total"].is_number());
    let f = fixture("dump");
    let (out, _) = ss(&["-s", "-tln", &format!("sport = :{}", f.port)]);
    assert!(out.contains(&format!("127.0.0.1:{}", f.port)));
    let file = f.dir.join("dump.bin");
    let (out, code) = ss(&[
        "-tl",
        "-D",
        file.to_str().unwrap(),
        &format!("sport = :{}", f.port),
    ]);
    assert_eq!((out.as_str(), code), ("", 0));
    let bytes = std::fs::read(&file).unwrap();
    let msgs = ss_rs::netlink::messages(&bytes).unwrap();
    assert_eq!(msgs.len(), 1);
    let (_, code) = ss(&["-t", "-D", "/nonexistent/dir/x"]);
    assert_eq!(code, 255);
}

#[test]
fn other_tables() {
    let (out, code) = ss(&["-A", "netlink", "-a", "-H"]);
    assert_eq!(code, 0);
    assert!(out.lines().any(|l| l.contains("rtnl:kernel")), "{out}");
    let (_, code) = ss(&["-0", "-a"]);
    assert_eq!(code, 0);
    let (_, code) = ss(&["-w", "-a", "-n"]);
    assert_eq!(code, 0);
    let (out, code) = ss(&["-S", "-a"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("State"));
}

#[test]
fn exit_codes_and_flags() {
    assert_eq!(ss(&["--bogus"]).1, 255);
    assert_eq!(ss(&["-f", "bogus"]).1, 255);
    assert_eq!(ss(&["-A", "bogus"]).1, 255);
    assert_eq!(ss(&["-t", "state", "bogus"]).1, 255);
    assert_eq!(ss(&["-t", "( sport = :1"]).1, 255);
    assert_eq!(ss(&["-t", "sport = :no-such-service-x"]).1, 1);
    assert_eq!(ss(&["-K"]).1, 255);
    let (out, code) = ss(&["-h"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("Usage: ss-rs"));
    let (out, _) = ss(&["-V"]);
    assert!(out.starts_with("ss-rs "));
    let (out, code) = ss(&["--man"]);
    assert_eq!(code, 0);
    assert!(out.contains(".SH FILTER"));
    let (out, code) = ss(&["--completions", "bash"]);
    assert_eq!(code, 0);
    assert!(out.contains("ss-rs"));
    assert_eq!(ss(&["--completions", "nope"]).1, 255);
    let (_, code) = ss(&["-t", "-A", "!tcp"]);
    assert_eq!(code, 0);
}
