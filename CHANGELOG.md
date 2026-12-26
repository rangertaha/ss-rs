# Changelog

All notable changes to this project are kept here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-15

### Added

- Socket listing over netlink sock_diag: inet_diag for TCP, UDP, raw, SCTP
  (endpoints and associations) and MPTCP over IPv4 and IPv6, unix_diag,
  packet_diag and netlink_diag.
- The /proc/net tables as a fallback when sock_diag is not available or
  PROC_ROOT is set.
- ss's table: Netid, State, Recv-Q, Send-Q, Local Address:Port, Peer
  Address:Port and Process, compact when stdout is not a terminal and
  spread over the terminal width or $COLUMNS when it is, as ss does.
- ss's command line: -t, -u, -w, -x, -S, -M, -0, -4, -6, -f, -A, -a, -l,
  -B, -n, -r, -H, -Q, -O, -F and -D, grouped short options and options
  mixed with filter words.
- -p processes from /proc/<pid>/fd, -e details (uid, inode, cookie,
  cgroup, v6only, shutdown, unix peers), -m socket memory, -i TCP
  information, -o timers, --cgroup and the -s summary.
- ss's filter expressions: state and exclude with state names and groups,
  src and dst with addresses, prefixes, ports and unix name patterns, sport
  and dport with =, !=, <, <=, >, >=, dev, autobound, and, or, not and
  parentheses.
- ss's exit codes: 0, 1 for an address or port that can't be parsed, 255
  for usage and filter syntax errors.
- --json output, one object per socket, and a JSON -s summary.
- A library crate with the netlink framing, the sock_diag requests and
  decoders, the /proc readers, the filter parser and ss's output.
- Unit tests, fixture tests on captured sock_diag replies, e2e tests on
  loopback sockets and a comparison with iproute2's ss (scripts/compare.sh
  and tests/compare.rs).
- .deb, .rpm and tarballs for x86_64 and aarch64, all with a static musl
  binary, a man page and bash, zsh and fish completions.

[Unreleased]: https://github.com/rangertaha/ss-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rangertaha/ss-rs/releases/tag/v0.1.0
