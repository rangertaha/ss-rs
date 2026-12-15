//! ss's command line, parsed the way getopt_long does: options and filter
//! words may be mixed, short options may be grouped (`-tlnp`), and option
//! arguments may be attached (`-finet`, `--family=inet`).

use crate::filter::{self, Expr};
use crate::format::Show;
use crate::sock::{Db, family, state};

/// A command line error. ss exits with 255 for these, and 1 for filter
/// addresses it can't parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub message: String,
    pub usage: bool,
    pub code: i32,
}

impl Error {
    fn usage(m: impl Into<String>) -> Error {
        Error {
            message: m.into(),
            usage: true,
            code: 255,
        }
    }

    fn plain(m: impl Into<String>, code: i32) -> Error {
        Error {
            message: m.into(),
            usage: false,
            code,
        }
    }
}

/// Everything the command line selects.
#[derive(Debug, Clone, Default)]
pub struct Options {
    pub show: Show,
    pub summary: bool,
    pub no_header: bool,
    pub no_queues: bool,
    pub json: bool,
    pub dbs: u32,
    pub families: u32,
    pub states: u32,
    pub filter: Option<Expr>,
    pub diag_file: Option<String>,
    /// Set when no table, family or filter word was given: `ss -s` alone
    /// prints only the summary.
    pub plain: bool,
}

#[derive(Debug, Clone)]
pub enum Action {
    Help,
    Version,
    Man,
    Completions(String),
    Run(Box<Options>),
}

/// Options ss has that ss-rs does not implement.
const UNSUPPORTED_SHORT: &str = "dTbEZzNK";

const LONG_FLAGS: &[(&str, char)] = &[
    ("help", 'h'),
    ("version", 'V'),
    ("numeric", 'n'),
    ("resolve", 'r'),
    ("all", 'a'),
    ("listening", 'l'),
    ("bound-inactive", 'B'),
    ("options", 'o'),
    ("extended", 'e'),
    ("memory", 'm'),
    ("processes", 'p'),
    ("info", 'i'),
    ("summary", 's'),
    ("ipv4", '4'),
    ("ipv6", '6'),
    ("packet", '0'),
    ("tcp", 't'),
    ("mptcp", 'M'),
    ("sctp", 'S'),
    ("udp", 'u'),
    ("raw", 'w'),
    ("unix", 'x'),
    ("no-header", 'H'),
    ("no-queues", 'Q'),
    ("oneline", 'O'),
];

const LONG_VALUES: &[(&str, char)] = &[
    ("family", 'f'),
    ("query", 'A'),
    ("socket", 'A'),
    ("diag", 'D'),
    ("filter", 'F'),
];

const LONG_UNSUPPORTED: &[&str] = &[
    "dccp",
    "threads",
    "bpf",
    "events",
    "context",
    "contexts",
    "net",
    "kill",
    "tipc",
    "tipcinfo",
    "vsock",
    "xdp",
    "tos",
    "bpf-maps",
    "bpf-map-id",
    "inet-sockopt",
];

struct State {
    o: Options,
    do_default: bool,
    state_filter: u32,
    filter_file: Option<String>,
    words: Vec<String>,
}

impl State {
    fn db_set(&mut self, mask: u32, enable: bool) {
        for db in Db::ALL {
            if mask & db.bit() == 0 {
                continue;
            }
            if enable {
                self.o.states |= db.default_states();
                self.o.dbs |= db.bit();
            } else {
                self.o.dbs &= !db.bit();
            }
        }
        self.do_default = false;
    }

    fn af_set(&mut self, f: u32) {
        self.o.states |= family::default_states(f);
        self.o.families |= f;
        self.do_default = false;
    }

    fn flag(&mut self, c: char) -> Result<Option<Action>, Error> {
        let s = &mut self.o.show;
        match c {
            'h' => return Ok(Some(Action::Help)),
            'V' | 'v' => return Ok(Some(Action::Version)),
            'n' => s.numeric = true,
            'r' => s.resolve = true,
            'a' => self.state_filter = state::ALL,
            'l' => self.state_filter = (1 << state::LISTEN) | (1 << state::CLOSE),
            'B' => self.state_filter = 1 << state::BOUND_INACTIVE,
            'o' => s.timers = true,
            'e' => s.extended = true,
            'm' => s.memory = true,
            'p' => s.processes = true,
            'i' => s.info = true,
            's' => self.o.summary = true,
            'H' => self.o.no_header = true,
            'Q' => self.o.no_queues = true,
            'O' => s.oneline = true,
            '4' => self.af_set(family::INET),
            '6' => self.af_set(family::INET6),
            '0' => {
                self.db_set(Db::PACKET_MASK, true);
                self.o.families |= family::PACKET;
            }
            't' => self.db_set(Db::Tcp.bit(), true),
            'M' => self.db_set(Db::Mptcp.bit(), true),
            'S' => self.db_set(Db::Sctp.bit(), true),
            'u' => self.db_set(Db::Udp.bit(), true),
            'w' => self.db_set(Db::Raw.bit(), true),
            'x' => {
                self.db_set(Db::UNIX_MASK, true);
                self.o.families |= family::UNIX;
            }
            _ => unreachable!(),
        }
        Ok(None)
    }

    fn value(&mut self, c: char, v: &str) -> Result<(), Error> {
        match c {
            'f' => {
                let f = family::parse(v)
                    .ok_or_else(|| Error::usage(format!("\"{v}\" is invalid family")))?;
                self.af_set(f);
            }
            'A' => {
                for w in v.split(',') {
                    let (enable, w) = match w.strip_prefix('!') {
                        Some(r) => (false, r),
                        None => (true, w),
                    };
                    let mask = Db::parse_query(w).ok_or_else(|| {
                        Error::usage(format!("\"{w}\" is illegal socket table id"))
                    })?;
                    self.db_set(mask, enable);
                }
            }
            'D' => self.o.diag_file = Some(v.to_string()),
            'F' => self.filter_file = Some(v.to_string()),
            _ => unreachable!(),
        }
        Ok(())
    }
}

fn is_flag(c: char) -> bool {
    "hVvnralBoempisHQO4606tMSuwx".contains(c)
}

fn is_value(c: char) -> bool {
    "fADF".contains(c)
}

/// Parses the arguments after the program name.
pub fn parse(argv: &[String]) -> Result<Action, Error> {
    let mut st = State {
        o: Options::default(),
        do_default: true,
        state_filter: 0,
        filter_file: None,
        words: Vec::new(),
    };
    let mut i = 0;
    while i < argv.len() {
        let a = &argv[i];
        i += 1;
        if a == "--" {
            st.words.extend(argv[i..].iter().cloned());
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            match name {
                "json" => st.o.json = true,
                "cgroup" => st.o.show.cgroup = true,
                "man" => return Ok(Action::Man),
                "completions" => {
                    let v = match inline {
                        Some(v) => v,
                        None => argv.get(i).cloned().ok_or_else(|| {
                            Error::usage("option '--completions' requires an argument")
                        })?,
                    };
                    return Ok(Action::Completions(v));
                }
                _ => {
                    if let Some(&(_, c)) = LONG_FLAGS.iter().find(|(n, _)| *n == name) {
                        if inline.is_some() {
                            return Err(Error::usage(format!(
                                "option '--{name}' doesn't allow an argument"
                            )));
                        }
                        if let Some(act) = st.flag(c)? {
                            return Ok(act);
                        }
                    } else if let Some(&(_, c)) = LONG_VALUES.iter().find(|(n, _)| *n == name) {
                        let v = match inline {
                            Some(v) => v,
                            None => {
                                let v = argv.get(i).cloned().ok_or_else(|| {
                                    Error::usage(format!("option '--{name}' requires an argument"))
                                })?;
                                i += 1;
                                v
                            }
                        };
                        st.value(c, &v)?;
                    } else if LONG_UNSUPPORTED.contains(&name) {
                        return Err(Error::usage(format!("option '--{name}' is not supported")));
                    } else {
                        return Err(Error::usage(format!("unrecognized option '{a}'")));
                    }
                }
            }
            continue;
        }
        if a.len() > 1 && a.starts_with('-') {
            let chars: Vec<char> = a[1..].chars().collect();
            let mut k = 0;
            while k < chars.len() {
                let c = chars[k];
                k += 1;
                if is_value(c) {
                    let v = if k < chars.len() {
                        chars[k..].iter().collect()
                    } else {
                        let v = argv.get(i).cloned().ok_or_else(|| {
                            Error::usage(format!("option requires an argument -- '{c}'"))
                        })?;
                        i += 1;
                        v
                    };
                    st.value(c, &v)?;
                    break;
                } else if is_flag(c) {
                    if let Some(act) = st.flag(c)? {
                        return Ok(act);
                    }
                } else if UNSUPPORTED_SHORT.contains(c) {
                    return Err(Error::usage(format!("option -{c} is not supported")));
                } else {
                    return Err(Error::usage(format!("invalid option -- '{c}'")));
                }
            }
            continue;
        }
        st.words.push(a.clone());
    }
    finish(st).map(|o| Action::Run(Box::new(o)))
}

fn finish(mut st: State) -> Result<Options, Error> {
    // ss reads `state` and `exclude` from its own arguments, before
    // joining the rest into the expression.
    let (mut states, used) = filter::parse_states(&st.words).map_err(filter_error)?;
    let mut words = filter::tokens(&st.words[used..]);
    if let Some(path) = &st.filter_file {
        let text = if path == "-" {
            std::io::read_to_string(std::io::stdin())
        } else {
            std::fs::read_to_string(path)
        }
        .map_err(|e| Error::plain(format!("fopen filter file: {e}"), 255))?;
        words = filter::tokens(&[text]);
        let (s, n) = filter::parse_states(&words).map_err(filter_error)?;
        states = s;
        words.drain(..n);
    }
    if let Some(s) = states {
        st.state_filter = s;
    }
    let plain = st.do_default && st.words.is_empty() && st.filter_file.is_none();
    let asked_families = st.o.families;
    if st.do_default {
        if st.state_filter == 0 {
            st.state_filter = state::CONN;
        }
        st.o.dbs = Db::MASK;
    }
    if st.state_filter != 0 {
        st.o.states = st.state_filter;
    }
    // A table brings in its family, and a family its tables, unless one
    // of them was asked for already.
    for db in Db::ALL {
        if st.o.dbs & db.bit() != 0 && st.o.families & db.families() == 0 {
            st.o.families |= db.families();
        }
    }
    for f in [
        family::INET,
        family::INET6,
        family::UNIX,
        family::PACKET,
        family::NETLINK,
    ] {
        if st.o.families & f != 0 && st.o.dbs & family::default_dbs(f) == 0 {
            st.o.dbs |= family::default_dbs(f);
        }
    }
    st.o.filter = filter::parse(&words, asked_families).map_err(filter_error)?;
    st.o.plain = plain;
    Ok(st.o)
}

fn filter_error(e: filter::Error) -> Error {
    match e {
        filter::Error::Syntax(_) => Error::usage(format!(
            "bison bellows (while parsing filter): \"syntax error!\" Sorry. ({e})"
        )),
        filter::Error::Address(m) => Error::plain(format!("{m}\nCannot parse dst/src address."), 1),
        filter::Error::State(_) => Error::plain(e.to_string(), 255),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(s: &str) -> Options {
        let argv: Vec<String> = s.split_whitespace().map(String::from).collect();
        match parse(&argv).unwrap() {
            Action::Run(o) => *o,
            a => panic!("{a:?}"),
        }
    }

    fn err(s: &str) -> Error {
        let argv: Vec<String> = s.split_whitespace().map(String::from).collect();
        parse(&argv).unwrap_err()
    }

    #[test]
    fn defaults() {
        let o = run("");
        assert_eq!(o.dbs, Db::MASK);
        assert_eq!(o.states, state::CONN);
        assert_eq!(o.families, family::ALL);
        assert!(o.plain);
        let o = run("-a");
        assert_eq!(o.states, state::ALL);
    }

    #[test]
    fn tables_and_states() {
        let o = run("-tlnp");
        assert_eq!(o.dbs, Db::Tcp.bit());
        assert_eq!(o.states, (1 << state::LISTEN) | (1 << state::CLOSE));
        assert!(o.show.numeric && o.show.processes);
        assert_eq!(o.families, family::INET | family::INET6);
        let o = run("-u");
        assert_eq!(o.states, 1 << state::ESTABLISHED);
        let o = run("-x");
        assert_eq!(o.dbs, Db::UNIX_MASK);
        assert_eq!(o.states, state::CONN);
        let o = run("-4");
        assert_eq!(o.dbs, Db::INET_MASK);
        assert_eq!(o.families, family::INET);
        let o = run("-x -4");
        assert_eq!(o.dbs, Db::UNIX_MASK | Db::INET_MASK);
        let o = run("-f link");
        assert_eq!(o.dbs, Db::PACKET_MASK);
        assert_eq!(o.states, 1 << state::CLOSE);
        let o = run("--family=netlink");
        assert_eq!(o.dbs, Db::Netlink.bit());
        let o = run("-A all,!tcp,!unix");
        assert_eq!(o.dbs, Db::INET_MASK & !Db::Tcp.bit());
        let o = run("--query tcp,udp -0wSM");
        assert_ne!(o.dbs & Db::PACKET_MASK, 0);
        assert_ne!(o.dbs & Db::Sctp.bit(), 0);
        let o = run("-B -t");
        assert_eq!(o.states, 1 << state::BOUND_INACTIVE);
    }

    #[test]
    fn filters_and_mixed_order() {
        let o = run("-tn state listening -H sport = :38127");
        assert!(o.no_header);
        assert_eq!(o.states, 1 << state::LISTEN);
        assert!(o.filter.is_some());
        assert!(!o.plain);
        let o = run("-t state established exclude established");
        assert_eq!(o.states, state::CONN);
        let o = run("-x src /tmp/*");
        assert!(matches!(
            o.filter,
            Some(Expr::Host(false, crate::filter::Host::Unix(_)))
        ));
        let o = run("-t -- sport = :1");
        assert!(o.filter.is_some());
    }

    #[test]
    fn display_flags() {
        let o = run("-eimoOrQs --json --cgroup -D /dev/null");
        assert!(o.show.extended && o.show.info && o.show.memory && o.show.timers);
        assert!(o.show.oneline && o.show.resolve && o.no_queues && o.summary);
        assert!(o.json && o.show.cgroup);
        assert_eq!(o.diag_file.as_deref(), Some("/dev/null"));
        assert!(o.plain);
        let o = run("--numeric --all --tcp --no-header --diag=/x");
        assert!(o.show.numeric && o.no_header);
        assert_eq!(o.diag_file.as_deref(), Some("/x"));
    }

    #[test]
    fn actions() {
        let p = |s: &str| parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>());
        assert!(matches!(p("-h"), Ok(Action::Help)));
        assert!(matches!(p("--help"), Ok(Action::Help)));
        assert!(matches!(p("-V"), Ok(Action::Version)));
        assert!(matches!(p("--man"), Ok(Action::Man)));
        assert!(matches!(p("--completions zsh"), Ok(Action::Completions(s)) if s == "zsh"));
        assert!(matches!(p("--completions=fish"), Ok(Action::Completions(s)) if s == "fish"));
    }

    #[test]
    fn errors() {
        assert_eq!(err("--bogus").code, 255);
        assert!(err("--bogus").usage);
        assert!(err("-f bogus").message.contains("invalid family"));
        assert!(err("-A bogus").message.contains("illegal socket table"));
        assert!(err("-q").message.contains("invalid option"));
        assert!(err("-K").message.contains("not supported"));
        assert!(err("--kill").message.contains("not supported"));
        assert!(err("-f").message.contains("requires an argument"));
        assert!(err("--family").message.contains("requires an argument"));
        assert!(err("--tcp=x").message.contains("doesn't allow"));
        assert!(err("--completions").usage);
        let e = err("-t state bogus");
        assert_eq!((e.code, e.usage), (255, false));
        assert!(err("-t ( sport = :1").usage);
        let e = err("-t sport = no-such-service-x");
        assert_eq!((e.code, e.usage), (1, false));
        assert_eq!(err("-F /nonexistent/x").code, 255);
    }

    #[test]
    fn filter_file() {
        let dir = std::env::temp_dir().join(format!("ss-rs-args-{}", std::process::id()));
        std::fs::write(&dir, "state listening\n( sport = :1 )\n").unwrap();
        let o = run(&format!("-t -F {}", dir.display()));
        std::fs::remove_file(&dir).unwrap();
        assert_eq!(o.states, 1 << state::LISTEN);
        assert!(o.filter.is_some());
    }
}
