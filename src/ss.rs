//! The engine behind the command: reads the selected socket tables,
//! applies the state and expression filters and prints the table, the
//! summary, JSON or a raw dump.

use std::io::{self, Write};
use std::path::PathBuf;

use crate::args::Options;
use crate::diag::{self, AF_INET, AF_INET6, Want};
use crate::filter::Context;
use crate::format::{self, Names};
use crate::json;
use crate::netlink;
use crate::proc::{self, SockStat};
use crate::sock::{Db, Socket, family, state};
use crate::table::{self, COL_NETID, COL_PROC, COL_RECVQ, COL_SENDQ, COL_STATE};

/// Where sockets come from: netlink, or /proc when PROC_ROOT is set or
/// netlink fails.
pub struct Source {
    nl: Option<netlink::Socket>,
    proc_root: PathBuf,
    force_proc: bool,
}

impl Source {
    pub fn new() -> Source {
        let force_proc = std::env::var_os("PROC_ROOT").is_some();
        Source {
            nl: None,
            proc_root: proc::root(),
            force_proc,
        }
    }

    /// Reads /proc only, under the given root.
    pub fn proc_only(root: PathBuf) -> Source {
        Source {
            nl: None,
            proc_root: root,
            force_proc: true,
        }
    }

    pub fn proc_root(&self) -> PathBuf {
        self.proc_root.clone()
    }

    fn dump(&mut self, payload: &[u8]) -> Option<Vec<Vec<u8>>> {
        if self.force_proc {
            return None;
        }
        if self.nl.is_none() {
            self.nl = Some(netlink::Socket::open().ok()?);
        }
        self.nl.as_mut()?.dump(payload).ok()
    }

    fn proc_table(&self, db: Db, v6: bool) -> Vec<Socket> {
        proc::read_table(&self.proc_root, db, v6).unwrap_or_default()
    }

    /// Reads one inet table for one family.
    fn inet(&mut self, db: Db, v6: bool, states: u32, want: Want) -> Vec<Socket> {
        let fam = if v6 { AF_INET6 } else { AF_INET };
        let req = diag::inet_request(fam, db, states, want, &[]);
        match self.dump(&req) {
            Some(msgs) => {
                let mut out = Vec::new();
                let mut last_ino = None;
                for m in msgs {
                    let Some(mut s) = diag::decode_inet(&m, db) else {
                        continue;
                    };
                    if db == Db::Sctp {
                        s.sctp_assoc = last_ino == Some(s.inode);
                        last_ino = Some(s.inode);
                    }
                    out.push(s);
                }
                out
            }
            None => self.proc_table(db, v6),
        }
    }

    /// Cookies of inet sockets whose local port was auto-assigned, found
    /// with kernel filter bytecode.
    fn autobound(&mut self, dbs: u32, families: u32) -> std::collections::HashSet<u64> {
        let mut set = std::collections::HashSet::new();
        for db in [Db::Tcp, Db::Udp] {
            if dbs & db.bit() == 0 {
                continue;
            }
            for (f, fam) in [(family::INET, AF_INET), (family::INET6, AF_INET6)] {
                if families & f == 0 {
                    continue;
                }
                let req = diag::inet_request(
                    fam,
                    db,
                    state::ALL,
                    Want::default(),
                    &diag::autobound_bytecode(),
                );
                for m in self.dump(&req).unwrap_or_default() {
                    if let Some(s) = diag::decode_inet(&m, db) {
                        set.insert(s.cookie);
                    }
                }
            }
        }
        set
    }

    /// Reads every selected table, in ss's order, keeping the sockets in
    /// the selected states.
    pub fn collect(&mut self, o: &Options) -> Vec<Socket> {
        let want = Want {
            info: o.show.info || o.json,
            mem: o.show.memory || o.json,
        };
        let mut all = Vec::new();
        let has = |db: Db| o.dbs & db.bit() != 0 && o.families & db.families() != 0;
        if has(Db::Netlink) {
            match self.dump(&diag::netlink_request()) {
                Some(m) => all.extend(m.iter().filter_map(|m| diag::decode_netlink(m))),
                None => all.extend(self.proc_table(Db::Netlink, false)),
            }
        }
        if has(Db::PacketRaw) || has(Db::PacketDgram) {
            match self.dump(&diag::packet_request()) {
                Some(m) => all.extend(m.iter().filter_map(|m| diag::decode_packet(m))),
                None => all.extend(self.proc_table(Db::PacketRaw, false)),
            }
        }
        if has(Db::UnixStream) || has(Db::UnixDgram) || has(Db::UnixSeq) {
            match self.dump(&diag::unix_request(o.states, want)) {
                Some(m) => all.extend(m.iter().filter_map(|m| diag::decode_unix(m))),
                None => all.extend(self.proc_table(Db::UnixStream, false)),
            }
        }
        for db in [Db::Raw, Db::Udp, Db::Tcp, Db::Mptcp, Db::Sctp] {
            if o.dbs & db.bit() == 0 {
                continue;
            }
            for (f, v6) in [(family::INET, false), (family::INET6, true)] {
                if o.families & f != 0 {
                    all.extend(self.inet(db, v6, o.states, want));
                }
            }
        }
        all.retain(|s| {
            if o.dbs & s.db.bit() == 0 || o.families & sock_family(s) == 0 {
                return false;
            }
            // Raw sockets are listed whatever their state, and SCTP
            // associations use their own states; the kernel has filtered
            // both already.
            if s.db == Db::Raw || s.sctp_assoc {
                return true;
            }
            let st = if s.state == state::NEW_SYN_RECV {
                state::SYN_RECV
            } else {
                s.state
            };
            o.states & (1 << st) != 0
        });
        if let Some(f) = &o.filter {
            let ctx = Context {
                autobound: if f.uses_autobound() {
                    self.autobound(o.dbs, o.families)
                } else {
                    Default::default()
                },
            };
            all.retain(|s| f.matches(s, &ctx));
        }
        all
    }
}

impl Default for Source {
    fn default() -> Self {
        Source::new()
    }
}

fn sock_family(s: &Socket) -> u32 {
    match &s.local {
        crate::sock::Addr::Inet { ip, .. } => {
            if ip.is_ipv4() {
                family::INET
            } else {
                family::INET6
            }
        }
        _ => s.db.families(),
    }
}

/// The width to lay the table out in: $COLUMNS if set, as ss reads it,
/// else the terminal's width when stdout is a terminal. None means compact
/// output.
pub fn screen_width() -> Option<usize> {
    if let Some(c) = std::env::var("COLUMNS")
        .ok()
        .and_then(|c| c.parse::<usize>().ok())
        .filter(|&c| c > 0)
    {
        return Some(c);
    }
    // SAFETY: isatty and ioctl only read the descriptor; ws is a valid
    // out-parameter for TIOCGWINSZ.
    unsafe {
        if libc::isatty(1) != 1 {
            return None;
        }
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(1, libc::TIOCGWINSZ, &mut ws) == 0 && ws.ws_col > 0 {
            Some(ws.ws_col as usize)
        } else {
            Some(80)
        }
    }
}

/// The -s summary.
pub fn summary(s: &SockStat) -> String {
    let row = |name: &str, a: u32, b: u32| format!("{name}\t  {:<9} {:<9} {:<9}\n", a + b, a, b);
    let mut o = format!("Total: {}\n", s.sockets);
    o.push_str(&format!(
        "TCP:   {} (estab {}, closed {}, orphaned {}, timewait {})\n\n",
        s.tcp_alloc + s.tcp_tw,
        s.tcp_estab,
        s.tcp_alloc
            .saturating_sub((s.tcp_inuse + s.tcp6_inuse).saturating_sub(s.tcp_tw)),
        s.tcp_orphan,
        s.tcp_tw
    ));
    o.push_str("Transport Total     IP        IPv6\n");
    o.push_str(&row("RAW", s.raw, s.raw6));
    o.push_str(&row("UDP", s.udp, s.udp6));
    o.push_str(&row("TCP", s.tcp_inuse, s.tcp6_inuse));
    o.push_str(&row(
        "INET",
        s.raw + s.udp + s.tcp_inuse,
        s.raw6 + s.udp6 + s.tcp6_inuse,
    ));
    o.push_str(&row("FRAG", s.frag, s.frag6));
    o.push('\n');
    o
}

/// Renders sockets as ss's table.
pub fn table(o: &Options, socks: &[Socket], names: &mut Names, screen: Option<usize>) -> String {
    let mut cols = table::columns();
    cols[COL_NETID].enabled = o.dbs.count_ones() > 1;
    cols[COL_STATE].enabled = o.states.count_ones() > 1;
    cols[COL_RECVQ].enabled = !o.no_queues;
    cols[COL_SENDQ].enabled = !o.no_queues;
    cols[COL_PROC].enabled = o.show.processes;
    let mut rows = Vec::new();
    if !o.no_header {
        rows.push(
            cols.iter()
                .filter(|c| c.enabled)
                .map(|c| c.header.to_string())
                .collect(),
        );
    }
    for s in socks {
        let (la, lp) = format::endpoint(s, false, &o.show, names);
        let (pa, pp) = format::endpoint(s, true, &o.show, names);
        let (netid, st) = if s.sctp_assoc {
            (String::new(), format!("`- {}", format::sctp_state(s.state)))
        } else {
            (s.netid().to_string(), state::name(s.state).to_string())
        };
        let fields = [
            netid,
            st,
            format!("{:<6}", s.rq),
            format!("{:<6}", s.sq),
            la,
            lp,
            pa,
            pp,
            format::process(s, &o.show, names),
            format::extra(s, &o.show, names),
        ];
        rows.push(
            fields
                .into_iter()
                .zip(&cols)
                .filter(|(_, c)| c.enabled)
                .map(|(f, _)| f)
                .collect(),
        );
    }
    table::render(&cols, &rows, screen)
}

/// Runs a parsed command line, writing to `out`. Returns the exit status.
pub fn run(o: &Options, src: &mut Source, out: &mut dyn Write) -> io::Result<i32> {
    if o.dbs == 0 {
        eprintln!("ss-rs: no socket tables to show with such filter.");
        return Ok(0);
    }
    if o.states == 0 {
        eprintln!("ss-rs: no socket states to show with such filter.");
        return Ok(0);
    }
    let mut names = Names::new(src.proc_root());
    if o.summary {
        let st = SockStat::read(&src.proc_root());
        if o.json {
            writeln!(out, "{}", json::summary(&st))?;
        } else {
            out.write_all(summary(&st).as_bytes())?;
        }
        if o.plain {
            return Ok(0);
        }
    }
    let socks = src.collect(o);
    if let Some(path) = &o.diag_file {
        let mut data = Vec::new();
        for s in socks.iter().filter(|s| s.db == Db::Tcp) {
            data.extend_from_slice(&s.raw);
        }
        if path == "-" {
            out.write_all(&data)?;
        } else if let Err(e) = std::fs::write(path, &data) {
            eprintln!("ss-rs: {path}: {e}");
            return Ok(255);
        }
        return Ok(0);
    }
    if o.json {
        let v = json::sockets(o, &socks, &mut names);
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&v).unwrap_or_default()
        )?;
    } else {
        out.write_all(table(o, &socks, &mut names, screen_width()).as_bytes())?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_text() {
        let s = SockStat {
            sockets: 670,
            tcp_inuse: 30,
            tcp_orphan: 0,
            tcp_tw: 3,
            tcp_alloc: 32,
            tcp6_inuse: 1,
            udp: 3,
            udp6: 9,
            raw: 0,
            raw6: 2,
            frag: 0,
            frag6: 0,
            tcp_estab: 23,
        };
        assert_eq!(
            summary(&s),
            "Total: 670\n\
             TCP:   35 (estab 23, closed 4, orphaned 0, timewait 3)\n\
             \n\
             Transport Total     IP        IPv6\n\
             RAW\t  2         0         2        \n\
             UDP\t  12        3         9        \n\
             TCP\t  31        30        1        \n\
             INET\t  45        33        12       \n\
             FRAG\t  0         0         0        \n\
             \n"
        );
    }

    #[test]
    fn not_a_terminal() {
        // Under the test harness stdout is captured, not a terminal.
        let _ = screen_width();
    }
}
