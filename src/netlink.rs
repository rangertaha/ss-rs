//! Netlink framing: message headers and attributes, and a NETLINK_SOCK_DIAG
//! socket that sends a dump request and collects the replies.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

pub const NETLINK_SOCK_DIAG: i32 = 4;
pub const SOCK_DIAG_BY_FAMILY: u16 = 20;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLM_F_REQUEST: u16 = 1;
pub const NLM_F_MULTI: u16 = 2;
pub const NLM_F_DUMP: u16 = 0x300;
pub const HDR_LEN: usize = 16;

/// Rounds up to the 4-byte alignment netlink uses.
pub fn align(n: usize) -> usize {
    (n + 3) & !3
}

/// A request: a netlink header for SOCK_DIAG_BY_FAMILY dumps followed by
/// the payload, padded.
pub fn request(seq: u32, payload: &[u8]) -> Vec<u8> {
    let len = HDR_LEN + payload.len();
    let mut b = Vec::with_capacity(align(len));
    b.extend_from_slice(&(len as u32).to_ne_bytes());
    b.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    b.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    b.extend_from_slice(&seq.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    b.extend_from_slice(payload);
    b.resize(align(len), 0);
    b
}

/// An attribute (struct rtattr / nlattr): length, type, data, padding.
pub fn attr(ty: u16, data: &[u8]) -> Vec<u8> {
    let len = 4 + data.len();
    let mut b = Vec::with_capacity(align(len));
    b.extend_from_slice(&(len as u16).to_ne_bytes());
    b.extend_from_slice(&ty.to_ne_bytes());
    b.extend_from_slice(data);
    b.resize(align(len), 0);
    b
}

/// One message from a reply buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Msg<'a> {
    pub ty: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
    pub payload: &'a [u8],
    /// The whole message, header included.
    pub raw: &'a [u8],
}

/// Splits a buffer from recv() into messages. A truncated or malformed
/// message ends the list with an error.
pub fn messages(buf: &[u8]) -> io::Result<Vec<Msg<'_>>> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + HDR_LEN <= buf.len() {
        let len = u32_at(buf, off) as usize;
        if len < HDR_LEN || off + len > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated netlink message",
            ));
        }
        out.push(Msg {
            ty: u16_at(buf, off + 4),
            flags: u16_at(buf, off + 6),
            seq: u32_at(buf, off + 8),
            pid: u32_at(buf, off + 12),
            payload: &buf[off + HDR_LEN..off + len],
            raw: &buf[off..off + len],
        });
        off += align(len);
    }
    Ok(out)
}

/// Splits attributes. The type has the nested and byte-order flags masked
/// off. Parsing stops at the first malformed attribute.
pub fn attrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= 4 {
        let len = u16_at(buf, 0) as usize;
        if len < 4 || len > buf.len() {
            break;
        }
        out.push((u16_at(buf, 2) & 0x3fff, &buf[4..len]));
        buf = &buf[align(len).min(buf.len())..];
    }
    out
}

/// The error code carried by an NLMSG_ERROR or NLMSG_DONE payload: a
/// negative errno, or 0.
pub fn error_code(payload: &[u8]) -> i32 {
    if payload.len() >= 4 {
        i32::from_ne_bytes(payload[..4].try_into().unwrap())
    } else {
        0
    }
}

pub fn u16_at(b: &[u8], off: usize) -> u16 {
    b.get(off..off + 2)
        .map(|s| u16::from_ne_bytes(s.try_into().unwrap()))
        .unwrap_or(0)
}

pub fn u32_at(b: &[u8], off: usize) -> u32 {
    b.get(off..off + 4)
        .map(|s| u32::from_ne_bytes(s.try_into().unwrap()))
        .unwrap_or(0)
}

pub fn u64_at(b: &[u8], off: usize) -> u64 {
    b.get(off..off + 8)
        .map(|s| u64::from_ne_bytes(s.try_into().unwrap()))
        .unwrap_or(0)
}

/// A NETLINK_SOCK_DIAG socket.
pub struct Socket {
    fd: OwnedFd,
    seq: u32,
}

impl Socket {
    pub fn open() -> io::Result<Socket> {
        // SAFETY: plain socket(2) call; the result is checked before use.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_SOCK_DIAG,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a fresh descriptor owned by nothing else.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Socket { fd, seq: 0 })
    }

    /// Sends a dump request with the given payload and returns the raw
    /// SOCK_DIAG_BY_FAMILY messages of the reply, headers included.
    pub fn dump(&mut self, payload: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let req = request(seq, payload);
        // SAFETY: an all-zero sockaddr_nl is valid; the kernel is the peer.
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: req and sa outlive the call and the lengths match them.
        let n = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                req.as_ptr().cast(),
                req.len(),
                0,
                (&sa as *const libc::sockaddr_nl).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            // SAFETY: buf is valid for buf.len() bytes.
            let n =
                unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if n == 0 {
                return Ok(out);
            }
            for m in messages(&buf[..n as usize])? {
                if m.seq != seq {
                    continue;
                }
                match m.ty {
                    NLMSG_DONE => {
                        let code = error_code(m.payload);
                        if code < 0 {
                            return Err(io::Error::from_raw_os_error(-code));
                        }
                        return Ok(out);
                    }
                    NLMSG_ERROR => {
                        let code = error_code(m.payload);
                        if code < 0 {
                            return Err(io::Error::from_raw_os_error(-code));
                        }
                        return Ok(out);
                    }
                    SOCK_DIAG_BY_FAMILY => out.push(m.raw.to_vec()),
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_header() {
        let r = request(7, &[1, 2, 3, 4, 5]);
        assert_eq!(r.len(), 24);
        assert_eq!(u32_at(&r, 0), 21);
        assert_eq!(u16_at(&r, 4), SOCK_DIAG_BY_FAMILY);
        assert_eq!(u16_at(&r, 6), NLM_F_REQUEST | NLM_F_DUMP);
        assert_eq!(u32_at(&r, 8), 7);
        assert_eq!(&r[16..21], &[1, 2, 3, 4, 5]);
        assert_eq!(&r[21..], &[0, 0, 0]);
    }

    #[test]
    fn attr_roundtrip() {
        let mut b = attr(4, b"cubic\0");
        b.extend(attr(0x8000 | 8, &[3]));
        b.extend(attr(2, &[]));
        let a = attrs(&b);
        assert_eq!(a.len(), 3);
        assert_eq!(a[0], (4, &b"cubic\0"[..]));
        assert_eq!(a[1], (8, &[3u8][..]));
        assert_eq!(a[2].1.len(), 0);
    }

    #[test]
    fn attrs_stop_at_garbage() {
        let mut b = attr(1, &[9, 9]);
        b.extend_from_slice(&[200, 0, 1, 0]);
        assert_eq!(attrs(&b).len(), 1);
        assert!(attrs(&[1, 0]).is_empty());
    }

    #[test]
    fn split_messages() {
        let mut buf = request(1, &[0; 4]);
        buf.extend(request(2, &[0; 6]));
        let ms = messages(&buf).unwrap();
        assert_eq!(ms.len(), 2);
        assert_eq!(ms[1].seq, 2);
        assert_eq!(ms[1].payload.len(), 6);
        assert_eq!(ms[1].raw.len(), 22);
        let mut bad = request(1, &[0; 4]);
        bad[0] = 99;
        assert!(messages(&bad).is_err());
    }

    #[test]
    fn error_codes() {
        assert_eq!(error_code(&(-2i32).to_ne_bytes()), -2);
        assert_eq!(error_code(&[]), 0);
        assert_eq!(u64_at(&[1, 0, 0, 0, 0, 0, 0, 0], 0), 1);
        assert_eq!(u64_at(&[1], 0), 0);
    }

    #[test]
    fn open_socket() {
        // Opening the socket needs no privileges on Linux.
        if let Ok(mut s) = Socket::open() {
            // An unknown family is refused by the kernel.
            let payload = [250u8, 0, 0, 0];
            assert!(s.dump(&payload).is_err());
        }
    }
}
