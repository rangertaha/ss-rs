//! Usage text, and a clap description of the command line used only to
//! generate the man page and shell completions. The command line itself is
//! parsed by `ss_rs::args`, the way ss's getopt_long does.

use clap::{Arg, ArgAction, Command};

pub const USAGE: &str = "\
Usage: ss-rs [ OPTIONS ]
       ss-rs [ OPTIONS ] [ FILTER ]
   -h, --help          this message
   -V, --version       output version information
   -n, --numeric       don't resolve service names
   -r, --resolve       resolve host names
   -a, --all           display all sockets
   -l, --listening     display listening sockets
   -B, --bound-inactive display TCP bound but inactive sockets
   -o, --options       show timer information
   -e, --extended      show detailed socket information
   -m, --memory        show socket memory usage
   -p, --processes     show process using socket
   -i, --info          show internal TCP information
   -s, --summary       show socket usage summary
       --cgroup        show cgroup information
       --json          print sockets as JSON

   -4, --ipv4          display only IP version 4 sockets
   -6, --ipv6          display only IP version 6 sockets
   -0, --packet        display PACKET sockets
   -t, --tcp           display only TCP sockets
   -M, --mptcp         display only MPTCP sockets
   -S, --sctp          display only SCTP sockets
   -u, --udp           display only UDP sockets
   -w, --raw           display only RAW sockets
   -x, --unix          display only Unix domain sockets
   -f, --family=FAMILY display sockets of type FAMILY
       FAMILY := {inet|inet6|link|unix|netlink}

   -H, --no-header     Suppress header line
   -Q, --no-queues     Suppress sending and receiving queue columns
   -O, --oneline       socket's data printed on a single line

   -A, --query=QUERY, --socket=QUERY
       QUERY := {all|inet|tcp|mptcp|udp|raw|unix|unix_dgram|unix_stream|unix_seqpacket|packet|packet_raw|packet_dgram|netlink|sctp}[,QUERY]

   -D, --diag=FILE     Dump raw information about TCP sockets to FILE
   -F, --filter=FILE   read filter information from FILE
       FILTER := [ state STATE-FILTER ] [ EXPRESSION ]
       STATE-FILTER := {all|connected|synchronized|bucket|big|TCP-STATES}
         TCP-STATES := {established|syn-sent|syn-recv|fin-wait-{1,2}|time-wait|closed|close-wait|last-ack|listening|closing}
          connected := {established|syn-sent|syn-recv|fin-wait-{1,2}|time-wait|close-wait|last-ack|closing}
       synchronized := {established|syn-recv|fin-wait-{1,2}|time-wait|close-wait|last-ack|closing}
             bucket := {syn-recv|time-wait}
                big := {established|syn-sent|fin-wait-{1,2}|closed|close-wait|last-ack|listening|closing}
";

/// The expression grammar, for the man page.
pub const EXPRESSION: &str = "\
EXPRESSION := TERM { or TERM }
TERM := FACTOR { [and] FACTOR }
FACTOR := not FACTOR | ( EXPRESSION ) | COND
COND := src HOST | dst HOST
      | sport OP PORT | dport OP PORT
      | dev [= | !=] NAME
      | autobound
HOST := ADDRESS[/PREFIX][:PORT] | [IPV6][:PORT] | *:PORT | :PORT
      | unix:PATTERN | PATTERN (with -x or -f unix)
OP := = == eq != ne neq < lt <= le leq > gt >= ge geq
or, and and not may also be written ||, && and !, or |, & and !.
";

macro_rules! compatibility {
    () => {
        "ss-rs takes ss's command line: grouped short options, options mixed with filter \
words, -f, -A, -F and -D. The table has ss's columns (Netid, State, Recv-Q, Send-Q, Local \
Address:Port, Peer Address:Port, Process) with ss's widths: spread over $COLUMNS when it is \
set, else over the terminal width when stdout is a terminal, else compact.

Sockets are read over netlink sock_diag: inet_diag for TCP, UDP, raw, SCTP and MPTCP over \
IPv4 and IPv6, unix_diag, packet_diag and netlink_diag. When sock_diag is not available, or \
PROC_ROOT is set, the /proc/net tables are read instead; they lack some details, such as \
the backlog of listening sockets and unix peers. Processes for -p come from /proc/<pid>/fd; \
other users' processes are skipped without privileges, as with ss.

Filters: state and exclude, src and dst with addresses, prefixes, ports and unix name \
patterns, sport and dport with =, !=, <, <=, >, >= (and eq, ne, lt, le, gt, ge), dev, \
autobound, and, or, not and parentheses.

Not supported: -K, -E, -N, -T, -b, -Z, -z, -d, --tos, --tipc, --vsock, --xdp and packet or \
netlink addresses in filters. --json is new."
    };
}

pub const COMPATIBILITY: &str = compatibility!();

pub const EXIT_STATUS: &str = "0 on success, also when no socket matches; 1 when an address \
or port in the filter can't be parsed; 255 for usage errors, unknown options, families, \
tables or states, and filter syntax errors.";

/// The command line as clap sees it, for the man page and completions.
pub fn command() -> Command {
    let flag = |name: &'static str, short: Option<char>, help: &'static str| {
        let a = Arg::new(name)
            .long(name)
            .action(ArgAction::SetTrue)
            .help(help);
        match short {
            Some(c) => a.short(c),
            None => a,
        }
    };
    let value = |name: &'static str, short: char, v: &'static str, help: &'static str| {
        Arg::new(name)
            .long(name)
            .short(short)
            .value_name(v)
            .action(ArgAction::Append)
            .help(help)
    };
    Command::new("ss-rs")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Socket statistics with ss's command line and output")
        .long_about(
            "Lists TCP, UDP, raw, SCTP, MPTCP, unix, packet and netlink sockets the way \
             iproute2's ss does, read over netlink sock_diag, with the owning processes, \
             timers, memory and TCP information, and ss's filter expressions.",
        )
        .disable_help_flag(true)
        .disable_version_flag(true)
        .arg(
            Arg::new("expression")
                .value_name("FILTER")
                .num_args(0..)
                .help("[ state STATE-FILTER ] [ EXPRESSION ], e.g. state established '( dport = :443 )'"),
        )
        .arg(flag("help", Some('h'), "Print help"))
        .arg(flag("version", Some('V'), "Print version"))
        .arg(flag("numeric", Some('n'), "Don't resolve service names"))
        .arg(flag("resolve", Some('r'), "Resolve host names"))
        .arg(flag("all", Some('a'), "Display all sockets"))
        .arg(flag("listening", Some('l'), "Display listening sockets"))
        .arg(flag(
            "bound-inactive",
            Some('B'),
            "Display TCP bound but inactive sockets",
        ))
        .arg(flag("options", Some('o'), "Show timer information"))
        .arg(flag("extended", Some('e'), "Show detailed socket information"))
        .arg(flag("memory", Some('m'), "Show socket memory usage"))
        .arg(flag("processes", Some('p'), "Show processes using the socket"))
        .arg(flag("info", Some('i'), "Show internal TCP information"))
        .arg(flag("summary", Some('s'), "Show socket usage summary"))
        .arg(flag("cgroup", None, "Show cgroup information"))
        .arg(flag("json", None, "Print sockets as JSON"))
        .arg(flag("ipv4", Some('4'), "Display only IPv4 sockets"))
        .arg(flag("ipv6", Some('6'), "Display only IPv6 sockets"))
        .arg(flag("packet", Some('0'), "Display packet sockets"))
        .arg(flag("tcp", Some('t'), "Display TCP sockets"))
        .arg(flag("mptcp", Some('M'), "Display MPTCP sockets"))
        .arg(flag("sctp", Some('S'), "Display SCTP sockets"))
        .arg(flag("udp", Some('u'), "Display UDP sockets"))
        .arg(flag("raw", Some('w'), "Display raw sockets"))
        .arg(flag("unix", Some('x'), "Display unix domain sockets"))
        .arg(
            value(
                "family",
                'f',
                "FAMILY",
                "Display sockets of a family: inet, inet6, link, unix or netlink",
            )
            .value_parser(["inet", "inet6", "link", "unix", "netlink"]),
        )
        .arg(flag("no-header", Some('H'), "Suppress the header line"))
        .arg(flag("no-queues", Some('Q'), "Suppress the queue columns"))
        .arg(flag("oneline", Some('O'), "Print each socket on a single line"))
        .arg(value(
            "query",
            'A',
            "QUERY",
            "Socket tables to show, comma separated (all, inet, tcp, udp, raw, unix, packet, netlink, ...)",
        ))
        .arg(value(
            "diag",
            'D',
            "FILE",
            "Dump raw information about TCP sockets to FILE",
        ))
        .arg(value("filter", 'F', "FILE", "Read the filter from FILE"))
        .after_long_help(concat!("Compatibility with ss:\n\n", compatibility!()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn command_is_valid() {
        super::command().debug_assert();
    }
}
