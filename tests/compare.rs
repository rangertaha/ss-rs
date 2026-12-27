//! Side by side with iproute2's ss: both list sockets this test opens on
//! loopback, selected with a filter, and the output must match once last
//! send and receive times (and the padding they change) are masked.
//! Skipped when ss is not installed. scripts/compare.sh runs a longer list
//! of cases.

use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::Command;

use assert_cmd::cargo::cargo_bin;

fn ss_available() -> bool {
    Command::new("ss")
        .arg("-V")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// iproute2 before 7.3 pads the column in front of the extended info, and
/// ss-rs follows 7.3.
fn old_padding() -> bool {
    let o = Command::new("ss").arg("-V").output().unwrap();
    let v = String::from_utf8_lossy(&o.stdout).into_owned();
    let mut n = v
        .rsplit("iproute2-")
        .next()
        .unwrap_or("")
        .split(|c: char| !c.is_ascii_digit())
        .map(|p| p.parse::<u32>().unwrap_or(0));
    (n.next().unwrap_or(0), n.next().unwrap_or(0)) < (7, 3)
}

fn squeeze(s: &str) -> String {
    s.lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join("\n")
}

fn mask(s: &str) -> String {
    // The column padding follows the widest line, so it changes with the
    // masked values too: trailing spaces are dropped.
    s.lines()
        .map(|l| mask_line(l.trim_end()))
        .collect::<Vec<_>>()
        .join("\n")
}

fn mask_line(s: &str) -> String {
    s.split(' ')
        .map(|w| {
            for k in ["lastsnd:", "lastrcv:", "lastack:"] {
                if w.starts_with(k) {
                    return format!("{k}T");
                }
            }
            w.to_string()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn run(prog: &std::path::Path, opts: &str, filter: &str) -> (String, i32) {
    let o = Command::new(prog)
        .args(opts.split_whitespace())
        .arg(filter)
        .output()
        .unwrap();
    (
        mask(&String::from_utf8_lossy(&o.stdout)),
        o.status.code().unwrap_or(-1),
    )
}

#[test]
fn matches_iproute2_ss() {
    if !ss_available() {
        eprintln!("ss not installed, skipping");
        return;
    }
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (_a, _) = l.accept().unwrap();
    let u = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dir = std::env::temp_dir().join(format!("ss-rs-compare-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.sock");
    let x = UnixListener::bind(&path).unwrap();
    let _xc = UnixStream::connect(&path).unwrap();
    let _xa = x.accept().unwrap();
    // Let the connection age so the last send and receive times are not
    // zero (and left out) in one run but not the other.
    std::thread::sleep(std::time::Duration::from_millis(50));
    let (p, cp, up) = (
        l.local_addr().unwrap().port(),
        c.local_addr().unwrap().port(),
        u.local_addr().unwrap().port(),
    );
    let t = format!("( sport = :{p} or dport = :{p} )");
    let a = format!("( sport = :{p} or dport = :{p} or sport = :{up} )");
    let xs = format!("src {}/*", dir.display());
    let cases = [
        ("-tn", t.clone()),
        ("-tan", t.clone()),
        ("-tanp", t.clone()),
        ("-tane", t.clone()),
        ("-tanm", t.clone()),
        ("-tanO -eim", t.clone()),
        ("-tlnH", t.clone()),
        ("-tanQ", t.clone()),
        ("-tn state established", t.clone()),
        ("-tan", format!("dport = :{p} and sport = :{cp}")),
        (
            "-tan",
            format!("( dport > :{} and dport < :{} )", p - 1, p + 1),
        ),
        ("-tan", format!("src 127.0.0.0/8 and sport = :{p}")),
        ("-uanp", format!("sport = :{up}")),
        ("-tuan", a.clone()),
        ("-anp", a.clone()),
        ("-xanp", xs.clone()),
        ("-xane", xs.clone()),
        ("-xl", xs.clone()),
        ("-tn", "( sport = :1".to_string()),
        ("-tn", "sport = :no-such-service-x".to_string()),
    ];
    let rs = cargo_bin("ss-rs");
    let orig = std::path::PathBuf::from("ss");
    let old = old_padding();
    let mut bad = Vec::new();
    for (opts, filter) in &cases {
        let mut a = run(&orig, opts, filter);
        let mut b = run(&rs, opts, filter);
        if old {
            (a.0, b.0) = (squeeze(&a.0), squeeze(&b.0));
        }
        if a != b {
            bad.push(format!(
                "ss {opts} '{filter}'\n--- ss (exit {})\n{}\n--- ss-rs (exit {})\n{}",
                a.1, a.0, b.1, b.0
            ));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        bad.is_empty(),
        "{} of {} cases differ:\n{}",
        bad.len(),
        cases.len(),
        bad.join("\n\n")
    );
}
