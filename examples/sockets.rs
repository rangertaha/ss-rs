//! Opens a known set of sockets on loopback and keeps them open until
//! stdin closes. Prints one line of `key=value` pairs naming the ports and
//! paths, for the comparison script and tests.
//!
//! Opens: a TCP listener on 127.0.0.1 with one connection to it, a TCP
//! listener on [::1], UDP sockets on 127.0.0.1 and [::1], an SCTP listener
//! with one association (when the kernel has SCTP), a unix stream listener
//! with one connection, and a bound unix datagram socket.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};

fn sctp_pair() -> Option<(i32, i32, i32, u16, u16)> {
    // SAFETY: plain socket calls on fresh descriptors; the sockaddr is
    // fully initialised and its size is passed.
    unsafe {
        let l = libc::socket(libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_SCTP);
        if l < 0 {
            return None;
        }
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_family = libc::AF_INET as u16;
        sa.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        let len = std::mem::size_of::<libc::sockaddr_in>() as u32;
        if libc::bind(l, (&sa as *const libc::sockaddr_in).cast(), len) != 0
            || libc::listen(l, 1) != 0
        {
            return None;
        }
        let mut got: libc::sockaddr_in = std::mem::zeroed();
        let mut glen = len;
        libc::getsockname(l, (&mut got as *mut libc::sockaddr_in).cast(), &mut glen);
        let c = libc::socket(libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_SCTP);
        if libc::connect(c, (&got as *const libc::sockaddr_in).cast(), len) != 0 {
            return None;
        }
        let a = libc::accept(l, std::ptr::null_mut(), std::ptr::null_mut());
        let mut cl: libc::sockaddr_in = std::mem::zeroed();
        let mut clen = len;
        libc::getsockname(c, (&mut cl as *mut libc::sockaddr_in).cast(), &mut clen);
        Some((
            l,
            c,
            a,
            u16::from_be(got.sin_port),
            u16::from_be(cl.sin_port),
        ))
    }
}

fn main() {
    let dir = std::env::args()
        .nth(1)
        .unwrap_or_else(|| std::env::temp_dir().display().to_string());
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
    let (server, _) = tcp.accept().unwrap();
    let tcp6 = TcpListener::bind("[::1]:0").ok();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp6 = UdpSocket::bind("[::1]:0").ok();
    let path = format!("{dir}/ss-rs-{}.sock", std::process::id());
    let dpath = format!("{dir}/ss-rs-{}.dgram", std::process::id());
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&dpath);
    let ul = UnixListener::bind(&path).unwrap();
    let uc = UnixStream::connect(&path).unwrap();
    let (us, _) = ul.accept().unwrap();
    let ud = UnixDatagram::bind(&dpath).unwrap();
    let sctp = sctp_pair();

    let mut line = format!(
        "pid={} tcp={} est={} udp={} unix={} dgram={}",
        std::process::id(),
        tcp.local_addr().unwrap().port(),
        client.local_addr().unwrap().port(),
        udp.local_addr().unwrap().port(),
        path,
        dpath,
    );
    if let Some(l) = &tcp6 {
        line += &format!(" tcp6={}", l.local_addr().unwrap().port());
    }
    if let Some(u) = &udp6 {
        line += &format!(" udp6={}", u.local_addr().unwrap().port());
    }
    if let Some((_, _, _, p, c)) = sctp {
        line += &format!(" sctp={p} sctpc={c}");
    }
    println!("{line}");
    std::io::stdout().flush().unwrap();
    let mut buf = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut buf);
    drop((client, server, uc, us, ud, ul));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&dpath);
}
