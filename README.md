# ss-rs

[![Build](https://github.com/rangertaha/ss-rs/actions/workflows/release.yml/badge.svg)](https://github.com/rangertaha/ss-rs/actions/workflows/release.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://rangertaha.github.io/ss-rs/coverage.json)](https://rangertaha.github.io/ss-rs/)
[![Release](https://img.shields.io/github/v/release/rangertaha/ss-rs)](https://github.com/rangertaha/ss-rs/releases/latest)
[![crates.io](https://img.shields.io/crates/v/ss-rs-cli.svg)](https://crates.io/crates/ss-rs-cli)
[![Docs](https://img.shields.io/badge/docs-site-blue.svg)](https://rangertaha.github.io/ss-rs/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org)
[![Dependencies](https://deps.rs/repo/github/rangertaha/ss-rs/status.svg)](https://deps.rs/repo/github/rangertaha/ss-rs)
[![Downloads](https://img.shields.io/github/downloads/rangertaha/ss-rs/total)](https://github.com/rangertaha/ss-rs/releases)
[![Stars](https://img.shields.io/github/stars/rangertaha/ss-rs)](https://github.com/rangertaha/ss-rs/stargazers)

A Rust rewrite of iproute2's `ss` for Linux. It lists sockets the way ss
does, read over netlink sock_diag, so scripts and habits built around ss
carry over (see [Compared with ss](#compared-with-ss)).

* ss's table: Netid, State, Recv-Q, Send-Q, Local Address:Port, Peer Address:Port and Process, with ss's column widths
* TCP, UDP, raw, SCTP and MPTCP over IPv4 and IPv6 (inet_diag), unix sockets (unix_diag), packet sockets (packet_diag) and netlink sockets (netlink_diag)
* `/proc/net/*` as a fallback where sock_diag is not available
* `-t -u -w -x -S -M -0`, `-4 -6`, `-f`, `-A`, `-a -l -B`, `-n -r`, `-H -Q -O`
* `-p` processes from `/proc/<pid>/fd`, `-e` details, `-m` socket memory, `-i` TCP information, `-o` timers, `--cgroup`
* `-s` summary, `-D` raw TCP dump, `-F` filter files
* ss's filter expressions: `state` and `exclude`, `src`, `dst`, `sport`, `dport`, `dev` with `=`, `!=`, `<`, `<=`, `>`, `>=`, and `and`, `or`, `not` and parentheses
* ss's exit codes: 0, 1 for an address or port it can't parse, 255 for usage errors
* `--json` output

![ss-rs listing loopback sockets](docs/images/sockets.png)

## Requirements

* Linux
* [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer (edition 2024)

No root is needed. As with ss, `-p` shows only the processes you can read,
and some details (other users' cgroups, for example) need privileges.

## Installation

Download the `.deb`, `.rpm` or tarball for x86_64 or aarch64 from the
[Releases](https://github.com/rangertaha/ss-rs/releases) page. All of them
hold a static binary, so they install on any distribution release. They
include the man page and bash, zsh and fish completions.

```bash
sudo dpkg -i ss-rs_0.1.0-1_amd64.deb      # or _arm64.deb
# or
sudo rpm -i ss-rs-0.1.0-1.x86_64.rpm      # or .aarch64.rpm
```

From crates.io:

```bash
cargo install ss-rs-cli    # installs the command `ss-rs`
```

From source:

```bash
git clone https://github.com/rangertaha/ss-rs
cd ss-rs
cargo build --release
```

## Usage

Listening TCP sockets, with the process:

```
$ ss-rs -tlnp 'sport = :44221'
State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess                              
LISTEN 0      128        127.0.0.1:44221      0.0.0.0:*    users:(("sockets",pid=1421722,fd=3))
```

Established connections to or from a port, with ss's filter syntax:

```
$ ss-rs -tn state established '( dport = :44221 or sport = :44221 )'
Recv-Q Send-Q Local Address:Port  Peer Address:Port 
0      0          127.0.0.1:44221    127.0.0.1:51136
0      0          127.0.0.1:51136    127.0.0.1:44221
```

TCP information:

```
$ ss-rs -ti 'sport = :44221'
State Recv-Q Send-Q Local Address:Port  Peer Address:Port 
ESTAB 0      0          127.0.0.1:44221    127.0.0.1:51136
	 cubic wscale:10,10 rto:200 rtt:0.026/0.013 mss:32768 pmtu:65535 rcvmss:536 advmss:65483 cwnd:10 segs_in:2 send 101Gbps lastsnd:153576 lastrcv:153576 lastack:153576 pacing_rate 202Gbps delivered:1 app_limited rcv_space:65483 rcv_ssthresh:65483 minrtt:0.026 snd_wnd:65536 rcv_wnd:65483
```

Unix sockets by path:

```
$ ss-rs -xl 'src /tmp/ss-rs-demo/*'
Netid State  Recv-Q Send-Q                       Local Address:Port     Peer Address:Port
u_str LISTEN 0      4096    /tmp/ss-rs-demo/ss-rs-1421722.sock 72873463            * 0   
u_dgr UNCONN 0      0      /tmp/ss-rs-demo/ss-rs-1421722.dgram 72873466            * 0   
```

The summary:

```
$ ss-rs -s
Total: 668
TCP:   115 (estab 41, closed 51, orphaned 0, timewait 64)

Transport Total     IP        IPv6
RAW	  2         0         2        
UDP	  14        4         10       
TCP	  50        48        2        
INET	  66        52        14       
FRAG	  0         0         0        
```

JSON, one object per socket:

```
$ ss-rs -tlnp 'sport = :44221' --json
[
  {
    "netid": "tcp",
    "state": "LISTEN",
    "recv_q": 0,
    "send_q": 128,
    "local": {
      "address": "127.0.0.1",
      "port": 44221
    },
    "peer": {
      "address": "0.0.0.0",
      "port": 0
    },
    "users": [
      {
        "name": "sockets",
        "pid": 1421722,
        "fd": 3
      }
    ],
    ...
```

`ss-rs -h` lists every option and `man ss-rs` describes them, with the
filter grammar.

### As a library

```rust
use ss_rs::diag::{self, Want};
use ss_rs::netlink;
use ss_rs::sock::{Db, state};

let mut nl = netlink::Socket::open().unwrap();
let req = diag::inet_request(diag::AF_INET, Db::Tcp, 1 << state::LISTEN, Want::default(), &[]);
for msg in nl.dump(&req).unwrap() {
    if let Some(s) = diag::decode_inet(&msg, Db::Tcp) {
        println!("{:?} -> inode {}", s.local, s.inode);
    }
}
```

`netlink` frames netlink messages, `diag` builds sock_diag requests and
decodes the replies into sockets, `proc` reads the `/proc/net` tables, `filter` parses and evaluates ss's
filter expressions and `format` and `table` print ss's output.

## Compared with ss

ss-rs was written from ss's man page, its help and its observed output. The
comparison script opens TCP, UDP, SCTP, unix, raw and packet sockets on
loopback, runs iproute2 6.16's ss and ss-rs with the same options and a
filter that selects those sockets, and diffs stdout and the exit status,
with the last send and receive times, timer counters, busy times and the
`-s` total masked:

```bash
make compare
```

Last run: 119 of 119 cases the same. The cases cover every table, `-a`,
`-l`, `-e`, `-m`, `-i`, `-o`, `-p`, `-O`, `-H`, `-Q`, `-r`, `-s`, `-D`,
`-f`, `-A`, state filters, address, port and unix name filters with every
operator, terminal widths set with `COLUMNS`, and usage and filter errors.
`cargo test` runs a shorter list of the same comparison when ss is
installed.

The same query with each tool:

| ss-rs | ss |
|---|---|
| ![ss-rs](docs/images/compare-ss-rs.png) | ![ss](docs/images/compare-ss.png) |

Differences:

* `-V` prints `ss-rs 0.1.0`.
* With the `/proc/net` fallback (no sock_diag, or `PROC_ROOT` set) the
  backlog of listening sockets, unix peers, TCP information and socket
  memory are missing, as they are with ss.
* Not supported, and a usage error if given: `-K`, `-E`, `-N`, `-T`, `-b`,
  `-Z`, `-z`, `-d`, `--tos`, `--tipc`, `--vsock` and `--xdp`.
* Packet and netlink addresses in filters are not supported.
* `--json` is new.

## Documentation

The docs site at https://rangertaha.github.io/ss-rs/ goes live once Pages
publishes from a version tag. The library API is documented on
[docs.rs](https://docs.rs/ss-rs-cli). See also
[CONTRIBUTING.md](CONTRIBUTING.md) and the [CHANGELOG](CHANGELOG.md).

## TODO

* Killing sockets with `-K`
* Events with `-E`
* Network namespaces with `-N`
* Thread details with `-T` and BPF details with `-b`
* SELinux contexts with `-Z` and `-z`
* `--tos`, TIPC, vsock and XDP sockets
* Packet and netlink addresses in filters
* `sctp_info` fields for SCTP with `-i`

## License

MIT, see [LICENSE](LICENSE).
