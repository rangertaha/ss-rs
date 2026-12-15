//! ss's filter language: a leading list of `state` and `exclude` words,
//! then an expression over addresses and ports.
//!
//! ```text
//! FILTER := [ state STATE-FILTER ] [ EXPRESSION ]
//! EXPRESSION := TERM { (or | '|' | '||') TERM }
//! TERM := FACTOR { [and | '&' | '&&'] FACTOR }
//! FACTOR := (not | '!') FACTOR | '(' EXPRESSION ')' | COND
//! COND := (src | dst) [= | ==] HOST
//!       | (sport | dport) [OP] PORT
//!       | dev [= | == | != ] NAME
//!       | autobound
//! OP := = | == | eq | != | ne | neq | > | gt | >= | ge | geq | < | lt | <= | le | leq
//! ```

use std::collections::HashSet;
use std::ffi::CString;
use std::fmt;
use std::net::{IpAddr, ToSocketAddrs};

use crate::sock::{Addr, Socket, family, state};

/// Why a filter did not parse. ss exits with 255 for syntax errors and 1
/// for addresses and ports it can't read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Syntax(String),
    Address(String),
    State(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Syntax(s) => write!(f, "syntax error in filter: {s}"),
            Error::Address(s) => write!(f, "{s}\nCannot parse dst/src address."),
            Error::State(s) => write!(f, "wrong state name: {s}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

impl Op {
    fn parse(w: &str) -> Option<Op> {
        Some(match w {
            "=" | "==" | "eq" => Op::Eq,
            "!=" | "ne" | "neq" => Op::Ne,
            ">" | "gt" => Op::Gt,
            ">=" | "ge" | "geq" => Op::Ge,
            "<" | "lt" => Op::Lt,
            "<=" | "le" | "leq" => Op::Le,
            _ => return None,
        })
    }

    fn test(self, a: u16, b: u16) -> bool {
        match self {
            Op::Eq => a == b,
            Op::Ne => a != b,
            Op::Gt => a > b,
            Op::Ge => a >= b,
            Op::Lt => a < b,
            Op::Le => a <= b,
        }
    }
}

/// An address condition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    /// IP networks (any of them; none means any address), an optional
    /// family restriction and an optional port.
    Inet {
        nets: Vec<(IpAddr, u8)>,
        v6: Option<bool>,
        port: Option<u16>,
    },
    /// A shell pattern matched against unix socket names.
    Unix(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    /// `src` (false) or `dst` (true).
    Host(bool, Host),
    /// `sport` (false) or `dport` (true).
    Port(bool, Op, u16),
    Dev(bool, u32),
    Autobound,
}

/// What a filter needs besides the socket itself.
#[derive(Default)]
pub struct Context {
    /// Cookies of inet sockets with an auto-assigned local port.
    pub autobound: HashSet<u64>,
}

impl Expr {
    pub fn matches(&self, s: &Socket, ctx: &Context) -> bool {
        match self {
            Expr::And(a, b) => a.matches(s, ctx) && b.matches(s, ctx),
            Expr::Or(a, b) => a.matches(s, ctx) || b.matches(s, ctx),
            Expr::Not(a) => !a.matches(s, ctx),
            Expr::Host(dst, h) => host_matches(h, if *dst { &s.peer } else { &s.local }),
            Expr::Port(dst, op, p) => {
                let port = if *dst { s.rport() } else { s.lport() };
                port.is_some_and(|port| op.test(port, *p))
            }
            Expr::Dev(eq, idx) => (s.ifindex == *idx) == *eq,
            Expr::Autobound => s.db.is_inet() && ctx.autobound.contains(&s.cookie),
        }
    }

    /// Whether the expression uses `autobound`, which needs an extra dump.
    pub fn uses_autobound(&self) -> bool {
        match self {
            Expr::And(a, b) | Expr::Or(a, b) => a.uses_autobound() || b.uses_autobound(),
            Expr::Not(a) => a.uses_autobound(),
            Expr::Autobound => true,
            _ => false,
        }
    }
}

fn net_contains(net: IpAddr, plen: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) => {
            let bits = plen.min(32) as u32;
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            u32::from(n) & mask == u32::from(a) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            let bits = plen.min(128) as u32;
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            u128::from(n) & mask == u128::from(a) & mask
        }
        _ => false,
    }
}

/// fnmatch(3) with no flags, as ss uses for unix socket names.
pub fn glob(pattern: &str, name: &str) -> bool {
    let (Ok(p), Ok(n)) = (CString::new(pattern), CString::new(name)) else {
        return false;
    };
    // SAFETY: both are valid NUL-terminated strings.
    unsafe { libc::fnmatch(p.as_ptr(), n.as_ptr(), 0) == 0 }
}

fn host_matches(h: &Host, a: &Addr) -> bool {
    match (h, a) {
        (Host::Inet { nets, v6, port }, Addr::Inet { ip, port: p }) => {
            if let Some(v6) = v6
                && ip.is_ipv6() != *v6
            {
                return false;
            }
            if port.is_some_and(|want| want != *p) {
                return false;
            }
            nets.is_empty()
                || nets
                    .iter()
                    .any(|(net, plen)| net_contains(*net, *plen, *ip))
        }
        (Host::Unix(pat), Addr::Unix(name)) => glob(pat, name.as_deref().unwrap_or("*")),
        (Host::Unix(pat), Addr::None) => glob(pat, "*"),
        _ => false,
    }
}

/// Looks up a service name in /etc/services for any protocol.
fn service_port(name: &str) -> Option<u16> {
    let text = std::fs::read_to_string("/etc/services").ok()?;
    crate::proc::parse_services(&text)
        .into_iter()
        .find(|(_, n)| n == name)
        .map(|((_, p), _)| p)
}

fn parse_port(s: &str) -> Result<Option<u16>, Error> {
    if s.is_empty() || s == "*" {
        return Ok(None);
    }
    if let Ok(p) = s.parse::<u16>() {
        return Ok(Some(p));
    }
    service_port(s)
        .map(Some)
        .ok_or_else(|| Error::Address(format!("Error: \"{s}\" does not look like a port.")))
}

fn parse_net(s: &str, orig: &str) -> Result<Vec<(IpAddr, u8)>, Error> {
    if s.is_empty() || s == "*" {
        return Ok(Vec::new());
    }
    let bad = || {
        Error::Address(format!(
            "Error: an inet prefix is expected rather than \"{orig}\"."
        ))
    };
    let (addr, plen) = match s.split_once('/') {
        Some((a, l)) => (a, Some(l.parse::<u8>().map_err(|_| bad())?)),
        None => (s, None),
    };
    if let Ok(ip) = addr.parse::<IpAddr>() {
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let plen = plen.unwrap_or(max);
        if plen > max {
            return Err(bad());
        }
        return Ok(vec![(ip, plen)]);
    }
    if plen.is_some() {
        return Err(bad());
    }
    let addrs: Vec<(IpAddr, u8)> = (addr, 0)
        .to_socket_addrs()
        .map_err(|_| bad())?
        .map(|sa| (sa.ip(), if sa.is_ipv4() { 32 } else { 128 }))
        .collect();
    if addrs.is_empty() {
        return Err(bad());
    }
    Ok(addrs)
}

/// Parses the operand of src or dst. `families` decides how a word without
/// a prefix is read: as a unix name when only unix sockets are selected.
pub fn parse_host(word: &str, families: u32) -> Result<Host, Error> {
    if let Some(p) = word.strip_prefix("unix:") {
        return Ok(Host::Unix(p.to_string()));
    }
    if word.starts_with("link:") || word.starts_with("nl:") || word.starts_with("netlink:") {
        return Err(Error::Address(format!(
            "Error: \"{word}\": packet and netlink addresses are not supported in filters."
        )));
    }
    let (rest, v6) = if let Some(r) = word.strip_prefix("inet6:") {
        (r, Some(true))
    } else if let Some(r) = word.strip_prefix("inet:") {
        (r, Some(false))
    } else {
        if families == family::UNIX {
            return Ok(Host::Unix(word.to_string()));
        }
        (word, None)
    };
    let (addr, port) = if let Some(r) = rest.strip_prefix('[') {
        let (a, after) = r.split_once(']').ok_or_else(|| {
            Error::Address(format!(
                "Error: an inet prefix is expected rather than \"{word}\"."
            ))
        })?;
        // "[addr]", "[addr]:port", "[addr]/plen" or "[addr]/plen:port".
        match after.strip_prefix('/') {
            Some(r) => {
                let (l, p) = r.split_once(':').unwrap_or((r, ""));
                (format!("{a}/{l}"), p.to_string())
            }
            None => (
                a.to_string(),
                after.strip_prefix(':').unwrap_or("").to_string(),
            ),
        }
    } else if rest.matches(':').count() == 1 {
        let (a, p) = rest.split_once(':').unwrap();
        (a.to_string(), p.to_string())
    } else {
        (rest.to_string(), String::new())
    };
    Ok(Host::Inet {
        nets: parse_net(&addr, word)?,
        v6,
        port: parse_port(&port)?,
    })
}

fn parse_port_word(word: &str) -> Result<u16, Error> {
    let w = word.strip_prefix('*').unwrap_or(word);
    let w = w.strip_prefix(':').unwrap_or(w);
    match parse_port(w)? {
        Some(p) => Ok(p),
        None => Err(Error::Address(format!(
            "Error: \"{word}\" does not look like a port."
        ))),
    }
}

struct Parser<'a> {
    toks: &'a [String],
    pos: usize,
    families: u32,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&str> {
        self.toks.get(self.pos).map(String::as_str)
    }

    fn next(&mut self) -> Option<&str> {
        let t = self.toks.get(self.pos).map(String::as_str);
        self.pos += 1;
        t
    }

    fn syntax(&self) -> Error {
        Error::Syntax(match self.toks.get(self.pos) {
            Some(t) => format!("unexpected \"{t}\""),
            None => "unexpected end".into(),
        })
    }

    fn expr(&mut self) -> Result<Expr, Error> {
        let mut e = self.term()?;
        while matches!(self.peek(), Some("or" | "|" | "||")) {
            self.pos += 1;
            e = Expr::Or(Box::new(e), Box::new(self.term()?));
        }
        Ok(e)
    }

    fn term(&mut self) -> Result<Expr, Error> {
        let mut e = self.factor()?;
        loop {
            match self.peek() {
                Some("and" | "&" | "&&") => {
                    self.pos += 1;
                }
                Some("or" | "|" | "||" | ")") | None => return Ok(e),
                Some(_) => {}
            }
            e = Expr::And(Box::new(e), Box::new(self.factor()?));
        }
    }

    fn factor(&mut self) -> Result<Expr, Error> {
        match self.peek() {
            Some("not" | "!") => {
                self.pos += 1;
                Ok(Expr::Not(Box::new(self.factor()?)))
            }
            Some("(") => {
                self.pos += 1;
                let e = self.expr()?;
                if self.next() != Some(")") {
                    self.pos -= 1;
                    return Err(self.syntax());
                }
                Ok(e)
            }
            _ => self.cond(),
        }
    }

    fn cond(&mut self) -> Result<Expr, Error> {
        let Some(word) = self.next().map(str::to_string) else {
            return Err(self.syntax());
        };
        match word.as_str() {
            "src" | "dst" => {
                if matches!(self.peek(), Some("=" | "==" | "eq")) {
                    self.pos += 1;
                }
                let arg = self.operand()?;
                Ok(Expr::Host(word == "dst", parse_host(&arg, self.families)?))
            }
            "sport" | "dport" => {
                let op = match self.peek().and_then(Op::parse) {
                    Some(op) => {
                        self.pos += 1;
                        op
                    }
                    None => Op::Eq,
                };
                let arg = self.operand()?;
                Ok(Expr::Port(word == "dport", op, parse_port_word(&arg)?))
            }
            "dev" => {
                let eq = match self.peek() {
                    Some("=" | "==" | "eq") => {
                        self.pos += 1;
                        true
                    }
                    Some("!=" | "ne" | "neq") => {
                        self.pos += 1;
                        false
                    }
                    _ => true,
                };
                let arg = self.operand()?;
                let idx = crate::proc::ifindex(&arg).ok_or_else(|| {
                    Error::Address(format!("Error: \"{arg}\" is not a valid device."))
                })?;
                Ok(Expr::Dev(eq, idx))
            }
            "autobound" => Ok(Expr::Autobound),
            _ => {
                // A bare word must still read as an address; even then
                // it is a syntax error, as in ss.
                parse_host(&word, self.families)?;
                self.pos -= 1;
                Err(self.syntax())
            }
        }
    }

    fn operand(&mut self) -> Result<String, Error> {
        match self.peek().map(str::to_string) {
            Some(t)
                if !matches!(
                    t.as_str(),
                    "(" | ")" | "and" | "&" | "&&" | "or" | "|" | "||" | "not" | "!"
                ) && Op::parse(&t).is_none() =>
            {
                self.pos += 1;
                Ok(t)
            }
            _ => Err(self.syntax()),
        }
    }
}

/// Splits filter arguments into words, as ss joins its arguments and splits
/// them on white space.
pub fn tokens(args: &[String]) -> Vec<String> {
    args.iter()
        .flat_map(|a| a.split_whitespace().map(str::to_string))
        .collect()
}

/// The leading `state` and `exclude` words. Returns the resulting state
/// mask (None if there were none, or if they cancelled out to nothing) and
/// the number of words used.
pub fn parse_states(toks: &[String]) -> Result<(Option<u32>, usize), Error> {
    let mut states = 0u32;
    let mut seen = false;
    let mut i = 0;
    while i < toks.len() {
        let excl = match toks[i].as_str() {
            "state" => false,
            "exclude" | "excl" => true,
            _ => break,
        };
        let Some(w) = toks.get(i + 1) else {
            return Err(Error::Syntax(format!("\"{}\" needs a state", toks[i])));
        };
        let bits = state::parse(w).ok_or_else(|| Error::State(w.clone()))?;
        if excl {
            if !seen {
                states = state::ALL;
            }
            states &= !bits;
        } else {
            states |= bits;
        }
        seen = true;
        i += 2;
    }
    Ok(((states != 0).then_some(states), i))
}

/// Parses an expression. `families` is the set of selected families, used
/// to read unprefixed unix names.
pub fn parse(toks: &[String], families: u32) -> Result<Option<Expr>, Error> {
    if toks.is_empty() {
        return Ok(None);
    }
    let mut p = Parser {
        toks,
        pos: 0,
        families,
    };
    let e = p.expr()?;
    if p.pos < toks.len() {
        return Err(p.syntax());
    }
    Ok(Some(e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sock::Db;

    fn toks(s: &str) -> Vec<String> {
        tokens(&[s.to_string()])
    }

    fn p(s: &str) -> Expr {
        parse(&toks(s), family::INET | family::INET6)
            .unwrap()
            .unwrap()
    }

    fn tcp(l: &str, lp: u16, r: &str, rp: u16) -> Socket {
        Socket::new(
            Db::Tcp,
            state::ESTABLISHED,
            Addr::Inet {
                ip: l.parse().unwrap(),
                port: lp,
            },
            Addr::Inet {
                ip: r.parse().unwrap(),
                port: rp,
            },
        )
    }

    fn m(f: &str, s: &Socket) -> bool {
        p(f).matches(s, &Context::default())
    }

    #[test]
    fn ports_and_operators() {
        let s = tcp("127.0.0.1", 48598, "127.0.0.1", 443);
        assert!(m("dport = :443", &s));
        assert!(m("dport == 443", &s));
        assert!(m("dport eq *:443", &s));
        assert!(m("dport 443", &s));
        assert!(m("dport != :80", &s));
        assert!(m("dport > :442 and dport < :444", &s));
        assert!(m("dport gt 442 && dport lt 444", &s));
        assert!(m("dport >= 443 & dport <= 443", &s));
        assert!(m("dport ge 443 dport le 443", &s));
        assert!(m("dport geq 443 dport leq 443 sport neq 1 sport ne 2", &s));
        assert!(!m("sport = :443", &s));
    }

    #[test]
    fn boolean_structure() {
        let s = tcp("127.0.0.1", 48598, "127.0.0.1", 443);
        assert!(m("( dport = :443 or sport = :443 )", &s));
        assert!(m("sport = :1 || dport = :443", &s));
        assert!(!m("not dport = :443", &s));
        assert!(m("! sport = :443", &s));
        assert!(m("sport = :1 or dport = :443 and src 127.0.0.1", &s));
        assert!(!m("( sport = :1 or dport = :443 ) and src 10.0.0.1", &s));
        assert_eq!(
            p("sport = :1 or sport = :2 and sport = :3"),
            Expr::Or(
                Box::new(Expr::Port(false, Op::Eq, 1)),
                Box::new(Expr::And(
                    Box::new(Expr::Port(false, Op::Eq, 2)),
                    Box::new(Expr::Port(false, Op::Eq, 3))
                ))
            )
        );
    }

    #[test]
    fn addresses() {
        let s = tcp("127.0.0.1", 38127, "10.1.2.3", 55);
        assert!(m("src 127.0.0.1", &s));
        assert!(m("src 127.0.0.1:38127", &s));
        assert!(!m("src 127.0.0.1:1", &s));
        assert!(m("src = 127.0.0.0/8", &s));
        assert!(m("dst == 10.0.0.0/8:55", &s));
        assert!(m("src *:38127", &s));
        assert!(m("src :38127", &s));
        assert!(m("src inet:127.0.0.1", &s));
        assert!(!m("src inet6:*", &s));
        assert!(!m("dst 10.1.2.4", &s));
        assert!(m("dst 0.0.0.0/0", &s));
        assert!(m("src localhost", &s));
        let v6 = tcp("::1", 80, "::", 0);
        assert!(m("src [::1]", &v6));
        assert!(m("src [::1]:80", &v6));
        assert!(m("src ::1", &v6));
        assert!(m("src [::]/0", &v6));
        assert!(m("src [::]/0:80", &v6));
        assert!(m("src ::/0", &v6));
        assert!(!m("src 127.0.0.1", &v6));
        assert!(!m("src unix:*", &v6));
    }

    #[test]
    fn unix_names() {
        let mut s = Socket::new(
            Db::UnixStream,
            state::LISTEN,
            Addr::Unix(Some("/run/a/x.sock".into())),
            Addr::None,
        );
        let unix = |f: &str| parse(&toks(f), family::UNIX).unwrap().unwrap();
        let ctx = Context::default();
        assert!(unix("src /run/a/*").matches(&s, &ctx));
        assert!(unix("src unix:/run/*/x.sock").matches(&s, &ctx));
        assert!(!unix("dst /run/a/*").matches(&s, &ctx));
        assert!(unix("dst *").matches(&s, &ctx));
        assert!(!unix("sport = :1").matches(&s, &ctx));
        assert!(m("src unix:/run/a/x.sock", &s));
        s.local = Addr::Unix(None);
        assert!(unix("src *").matches(&s, &ctx));
        assert!(glob("a?c", "abc"));
        assert!(!glob("a\0", "a"));
    }

    #[test]
    fn dev_and_autobound() {
        let mut s = tcp("127.0.0.1", 1, "127.0.0.1", 2);
        s.ifindex = 1;
        s.cookie = 9;
        assert!(m("dev lo", &s));
        assert!(m("dev = 1", &s));
        assert!(!m("dev != lo", &s));
        let e = p("autobound");
        assert!(e.uses_autobound());
        assert!(!p("dev lo").uses_autobound());
        assert!(p("not ( autobound or sport = :1 )").uses_autobound());
        assert!(!e.matches(&s, &Context::default()));
        let mut ctx = Context::default();
        ctx.autobound.insert(9);
        assert!(e.matches(&s, &ctx));
    }

    #[test]
    fn errors() {
        let e = |s: &str| parse(&toks(s), family::INET).unwrap_err();
        assert!(matches!(e("( sport = :1"), Error::Syntax(_)));
        assert!(matches!(e("sport"), Error::Syntax(_)));
        assert!(matches!(e("sport ="), Error::Syntax(_)));
        assert!(matches!(e("sport = :1 )"), Error::Syntax(_)));
        assert!(matches!(e("dst != 1.2.3.4"), Error::Syntax(_)));
        assert!(matches!(
            e("sport = foo-no-such-service"),
            Error::Address(_)
        ));
        assert!(matches!(e("bogus.invalid."), Error::Address(_)));
        assert!(matches!(e("src 1.2.3.4/40"), Error::Address(_)));
        assert!(matches!(e("src 1.2.3.4/x"), Error::Address(_)));
        assert!(matches!(e("src [::1"), Error::Address(_)));
        assert!(matches!(e("src link:eth0"), Error::Address(_)));
        assert!(matches!(e("dev no-such-if0"), Error::Address(_)));
        assert!(matches!(e("sport = *"), Error::Address(_)));
        assert!(e("( sport").to_string().contains("syntax"));
        assert!(e("bogus.invalid.").to_string().contains("Cannot parse"));
        assert_eq!(parse(&[], family::INET).unwrap(), None);
    }

    #[test]
    fn service_names() {
        if std::fs::read_to_string("/etc/services").is_ok_and(|t| t.contains("http")) {
            assert_eq!(p("sport = :http"), Expr::Port(false, Op::Eq, 80));
        }
    }

    #[test]
    fn states() {
        let (s, n) = parse_states(&toks("state established state listening sport = :1")).unwrap();
        assert_eq!(s, Some((1 << state::ESTABLISHED) | (1 << state::LISTEN)));
        assert_eq!(n, 4);
        let (s, _) = parse_states(&toks("exclude listening")).unwrap();
        assert_eq!(s, Some(state::ALL & !(1 << state::LISTEN)));
        let (s, _) = parse_states(&toks("state established excl established")).unwrap();
        assert_eq!(s, None);
        assert_eq!(parse_states(&toks("sport = :1")).unwrap(), (None, 0));
        assert!(matches!(
            parse_states(&toks("state bogus")),
            Err(Error::State(_))
        ));
        assert!(matches!(
            parse_states(&toks("state")),
            Err(Error::Syntax(_))
        ));
        assert!(
            Error::State("x".into())
                .to_string()
                .contains("wrong state name")
        );
    }
}
