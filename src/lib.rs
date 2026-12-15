//! Socket statistics for Linux, read over netlink sock_diag, and the engine
//! behind the `ss-rs` command.
//!
//! * [`netlink`] frames netlink messages and runs dump requests.
//! * [`diag`] builds inet_diag, unix_diag, packet_diag and netlink_diag
//!   requests and decodes the replies into [`sock::Socket`]s.
//! * [`proc`] reads the /proc/net tables when sock_diag is not available,
//!   maps sockets to processes and reads the -s counters.
//! * [`filter`] parses and runs ss's filter expressions.
//! * [`format`](mod@format), [`table`] and [`json`] print sockets the way ss does.
//!
//! ```no_run
//! use ss_rs::diag::{self, Want};
//! use ss_rs::netlink;
//! use ss_rs::sock::{Db, state};
//!
//! let mut nl = netlink::Socket::open().unwrap();
//! let req = diag::inet_request(diag::AF_INET, Db::Tcp, 1 << state::LISTEN, Want::default(), &[]);
//! for msg in nl.dump(&req).unwrap() {
//!     if let Some(s) = diag::decode_inet(&msg, Db::Tcp) {
//!         println!("{:?} -> inode {}", s.local, s.inode);
//!     }
//! }
//! ```
//!
//! The rest ([`args`], [`ss`]) is ss's command line and output, kept in the
//! library so it can be tested and reused.

pub mod args;
pub mod diag;
pub mod filter;
pub mod format;
pub mod json;
pub mod netlink;
pub mod proc;
pub mod sock;
pub mod ss;
pub mod table;
