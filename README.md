# ss-rs

A Rust rewrite of ss/netstat. Lists sockets over netlink (sock_diag) with the owning process.

This is a placeholder. Nothing works yet.

## Build

```
cargo build --release
```

## TODO

* TCP, UDP, unix and raw sockets
* Socket to process mapping
* Filters by state, port and address
* JSON output
