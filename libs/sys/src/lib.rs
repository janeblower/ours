//! The system calls of ours that need unsafe code and that neither rustix nor socket2 offer: socket
//! options by level and name, `recvmsg` and `recvmmsg` with control messages, and the CPU clock of
//! another thread of this process. Everything that reads what the kernel wrote — addresses,
//! control messages, option values — is safe code over bytes.
//!
//! The socket option and `recvmsg`/`recvmmsg` calls replace what ours took from the nix crate:
//! Copyright (c) 2015 Carl Lerche + nix-rust Authors; MIT, see `LICENSES/nix.txt` and `NOTICE`.

use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsFd, AsRawFd};
use std::time::Duration;

pub mod cmsg;

/// Messages one [`recvmmsg`] receives at most.
pub const MAX_BATCH: usize = 64;

/// Room for a source address: `sockaddr_in6`, the larger of the two families.
const NAME: usize = 28;

/// Room for control messages, aligned as `cmsghdr` is, since the kernel writes the headers in place.
#[derive(Clone, Copy, Debug)]
#[repr(C, align(8))]
pub struct Control<const N: usize>(pub [u8; N]);

impl<const N: usize> Default for Control<N> {
    fn default() -> Self {
        Control([0; N])
    }
}

/// What a received message carried besides its data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Message {
    pub len: usize,
    /// None for a family other than IPv4 and IPv6.
    pub source: Option<SocketAddr>,
    /// The bytes of the control buffer the kernel filled.
    pub control_len: usize,
    /// `MSG_TRUNC`, `MSG_CTRUNC` and the other flags the kernel returned.
    pub flags: i32,
}

/// `setsockopt` of an `int` option. Only an `int`: an option whose value is a structure may
/// hold an address the kernel reads or writes, which four bytes are too few to be.
pub fn set_int(fd: impl AsFd, level: i32, name: i32, value: i32) -> io::Result<()> {
    set(fd, level, name, &value.to_ne_bytes())
}

/// `getsockopt` of an `int` option, as [`set_int`].
pub fn get_int(fd: impl AsFd, level: i32, name: i32) -> io::Result<i32> {
    let mut value = [0; 4];
    let mut len = value.len() as libc::socklen_t;
    // SAFETY: the kernel writes at most `len` bytes into `value` and the length it wrote into
    // `len`; both outlive the call.
    let got = unsafe {
        libc::getsockopt(
            fd.as_fd().as_raw_fd(),
            level,
            name,
            value.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if got == 0 {
        Ok(i32::from_ne_bytes(value))
    } else {
        Err(io::Error::last_os_error())
    }
}

/// tcp-brutal's `TCP_BRUTAL_PARAMS`: `rate` in bytes per second and the window gain in tenths.
pub fn set_tcp_brutal_params(fd: impl AsFd, rate: u64, cwnd_gain: u32) -> io::Result<()> {
    const TCP_BRUTAL_PARAMS: i32 = 23301;
    // `struct brutal_params`, padding included.
    let mut value = [0; 16];
    value[..8].copy_from_slice(&rate.to_ne_bytes());
    value[8..12].copy_from_slice(&cwnd_gain.to_ne_bytes());
    set(fd, libc::IPPROTO_TCP, TCP_BRUTAL_PARAMS, &value)
}

fn set(fd: impl AsFd, level: i32, name: i32, value: &[u8]) -> io::Result<()> {
    // SAFETY: the kernel reads at most `value.len()` bytes from `value`, which outlives the
    // call; the callers' options take no addresses.
    let set = unsafe {
        libc::setsockopt(
            fd.as_fd().as_raw_fd(),
            level,
            name,
            value.as_ptr().cast(),
            value.len() as libc::socklen_t,
        )
    };
    if set == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn header<const N: usize>(
    name: &mut [u8; NAME],
    iov: *mut libc::iovec,
    control: &mut Control<N>,
) -> libc::msghdr {
    // SAFETY: an all-zero msghdr is valid, and musl's padding fields stay zero.
    let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
    header.msg_name = name.as_mut_ptr().cast();
    header.msg_namelen = NAME as libc::socklen_t;
    header.msg_iov = iov;
    header.msg_iovlen = 1;
    header.msg_control = control.0.as_mut_ptr().cast();
    header.msg_controllen = N as _;
    header
}

#[allow(
    clippy::unnecessary_cast,
    reason = "msg_controllen is socklen_t on musl"
)]
fn message(len: usize, name: &[u8; NAME], header: &libc::msghdr, room: usize) -> Message {
    Message {
        len,
        source: socket_addr(&name[..(header.msg_namelen as usize).min(NAME)]),
        control_len: (header.msg_controllen as usize).min(room),
        flags: header.msg_flags,
    }
}

/// `recvmsg` of one datagram into `buf`, its control messages into `control`.
pub fn recvmsg<const N: usize>(
    fd: impl AsFd,
    buf: &mut [u8],
    control: &mut Control<N>,
    flags: i32,
) -> io::Result<Message> {
    let mut name = [0; NAME];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut header = header(&mut name, &mut iov, control);
    // SAFETY: `header` points at `name`, `iov` (and through it `buf`) and `control`, all of which
    // outlive the call, with their sizes; the kernel writes only within them.
    let received = unsafe { libc::recvmsg(fd.as_fd().as_raw_fd(), &mut header, flags) };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(message(received as usize, &name, &header, N))
}

/// `recvmmsg`: datagram `i` into `bufs[i]`, its control messages into `controls[i]` and the rest
/// into `out[i]`, for as many as the shortest of the three and [`MAX_BATCH`] allow; how many came.
/// The headers are built anew on every call, so what one call received never shortens the next.
pub fn recvmmsg<const N: usize>(
    fd: impl AsFd,
    bufs: &mut [IoSliceMut<'_>],
    controls: &mut [Control<N>],
    out: &mut [Message],
    flags: i32,
) -> io::Result<usize> {
    let count = bufs.len().min(controls.len()).min(out.len()).min(MAX_BATCH);
    if count == 0 {
        return Ok(0);
    }
    let mut names = [[0; NAME]; MAX_BATCH];
    // SAFETY: an all-zero mmsghdr is valid, and musl's padding fields stay zero.
    let mut headers: [libc::mmsghdr; MAX_BATCH] = unsafe { std::mem::zeroed() };
    for (((slot, name), buf), control) in headers
        .iter_mut()
        .zip(&mut names)
        .zip(bufs.iter_mut())
        .zip(controls.iter_mut())
    {
        // `IoSliceMut` is ABI-compatible with `iovec` on Unix.
        let iov = (buf as *mut IoSliceMut<'_>).cast::<libc::iovec>();
        slot.msg_hdr = header(name, iov, control);
    }
    // SAFETY: each of the first `count` headers points at its own name, one iovec (and through it
    // a buffer) and control buffer, all of which outlive the call, with their sizes; the kernel
    // writes only within them and into the headers.
    let received = unsafe {
        libc::recvmmsg(
            fd.as_fd().as_raw_fd(),
            headers.as_mut_ptr(),
            count as libc::c_uint,
            flags as _,
            std::ptr::null_mut(),
        )
    };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    let received = (received as usize).min(count);
    for ((slot, header), name) in out.iter_mut().zip(&headers).zip(&names).take(received) {
        *slot = message(header.msg_len as usize, name, &header.msg_hdr, N);
    }
    Ok(received)
}

/// The address in the bytes of a `sockaddr_in` or `sockaddr_in6`; none for another family or
/// too few bytes.
pub fn socket_addr(bytes: &[u8]) -> Option<SocketAddr> {
    let field = |range: std::ops::Range<usize>| bytes.get(range);
    let family = u16::from_ne_bytes(field(0..2)?.try_into().ok()?);
    let port = u16::from_be_bytes(field(2..4)?.try_into().ok()?);
    match i32::from(family) {
        libc::AF_INET => {
            let ip: [u8; 4] = field(4..8)?.try_into().ok()?;
            Some(SocketAddrV4::new(Ipv4Addr::from(ip), port).into())
        }
        libc::AF_INET6 => {
            // As std and socket2 keep it: the field's bytes as they are.
            let flowinfo = u32::from_ne_bytes(field(4..8)?.try_into().ok()?);
            let ip: [u8; 16] = field(8..24)?.try_into().ok()?;
            let scope = u32::from_ne_bytes(field(24..28)?.try_into().ok()?);
            Some(SocketAddrV6::new(Ipv6Addr::from(ip), port, flowinfo, scope).into())
        }
        _ => None,
    }
}

/// The CPU time the thread `id` of this process has used.
pub fn thread_cpu_time(id: i32) -> io::Result<Duration> {
    // The clock of one thread, as glibc's pthread_getcpuclockid makes it: the inverted thread id
    // above CPUCLOCK_PERTHREAD_MASK | CPUCLOCK_SCHED.
    let clock: libc::clockid_t = (!id << 3) | 6;
    // SAFETY: an all-zero timespec is valid, padding included.
    let mut time: libc::timespec = unsafe { std::mem::zeroed() };
    // SAFETY: `time` outlives the call, which writes only it.
    if unsafe { libc::clock_gettime(clock, &mut time) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Duration::new(time.tv_sec as u64, time.tv_nsec as u32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    #[test]
    fn addresses_come_out_in_host_order() {
        let mut v4 = [0u8; 16];
        v4[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        v4[2..4].copy_from_slice(&8080u16.to_be_bytes());
        v4[4..8].copy_from_slice(&[203, 0, 113, 10]);
        assert_eq!(socket_addr(&v4), "203.0.113.10:8080".parse().ok());

        let mut v6 = [0u8; 28];
        v6[..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
        v6[2..4].copy_from_slice(&443u16.to_be_bytes());
        v6[4..8].copy_from_slice(&5u32.to_ne_bytes());
        v6[8..24].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        v6[24..28].copy_from_slice(&3u32.to_ne_bytes());
        assert_eq!(
            socket_addr(&v6),
            Some(SocketAddrV6::new("2001:db8::1".parse().unwrap(), 443, 5, 3).into())
        );
        assert_eq!(socket_addr(&v6[..20]), None, "a short sockaddr_in6");
        assert_eq!(socket_addr(&[0; 16]), None, "AF_UNSPEC");
    }

    #[test]
    fn an_option_set_reads_back() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        set_int(&socket, libc::SOL_SOCKET, libc::SO_RCVLOWAT, 7).unwrap();
        assert_eq!(
            get_int(&socket, libc::SOL_SOCKET, libc::SO_RCVLOWAT).unwrap(),
            7
        );
        let error = set_int(&socket, libc::SOL_SOCKET, -1, 0).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOPROTOOPT));
    }

    #[test]
    fn a_batch_comes_with_each_source_and_length() {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let to = receiver.local_addr().unwrap();
        let senders: Vec<_> = (0..3)
            .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        for (index, sender) in senders.iter().enumerate() {
            sender.send_to(&vec![index as u8; index + 1], to).unwrap();
        }
        let mut storage = [[0u8; 8]; 4];
        let mut bufs: Vec<_> = storage.iter_mut().map(|b| IoSliceMut::new(b)).collect();
        let mut controls = [Control::<64>::default(); 4];
        let mut out = [Message::default(); 4];
        let mut received = 0;
        // Loopback delivers before `send_to` returns; a second call takes any straggler.
        for _ in 0..2 {
            received += recvmmsg(
                &receiver,
                &mut bufs[received..],
                &mut controls[received..],
                &mut out[received..],
                libc::MSG_DONTWAIT,
            )
            .unwrap_or(0);
        }
        assert_eq!(received, 3);
        for (index, (message, sender)) in out.iter().zip(&senders).enumerate() {
            assert_eq!(message.len, index + 1, "datagram {index}");
            assert_eq!(message.source, sender.local_addr().ok(), "datagram {index}");
            assert_eq!(message.flags & libc::MSG_TRUNC, 0, "datagram {index}");
        }
        drop(bufs);
        assert_eq!(storage[2][..3], [2, 2, 2]);
        let error = recvmmsg(
            &receiver,
            &mut [IoSliceMut::new(&mut [0; 1])],
            &mut controls,
            &mut out,
            libc::MSG_DONTWAIT,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn what_the_kernel_cut_is_flagged() {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        set_int(&receiver, libc::IPPROTO_IP, libc::IP_PKTINFO, 1).unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        for _ in 0..2 {
            sender
                .send_to(b"hello", receiver.local_addr().unwrap())
                .unwrap();
        }

        let mut data = [0; 3];
        let mut control = Control::<{ cmsg::space(12) }>::default();
        let message = recvmsg(&receiver, &mut data, &mut control, 0).unwrap();
        assert_eq!((message.len, &data), (3, b"hel"));
        assert_eq!(message.source, sender.local_addr().ok());
        assert_eq!(
            message.flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC),
            libc::MSG_TRUNC
        );
        let read: Vec<_> = cmsg::messages(&control.0[..message.control_len]).collect();
        let [(libc::IPPROTO_IP, libc::IP_PKTINFO, info)] = read[..] else {
            panic!("not one IP_PKTINFO: {read:?}");
        };
        assert_eq!(info[8..12], [127, 0, 0, 1]);

        let mut control = Control::<4>::default();
        let message = recvmsg(&receiver, &mut [0; 8], &mut control, 0).unwrap();
        assert_eq!((message.len, message.control_len), (5, 0));
        assert_eq!(
            message.flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC),
            libc::MSG_CTRUNC
        );
    }

    #[test]
    fn a_thread_s_clock_counts_its_work() {
        let id = current_thread();
        let before = thread_cpu_time(id).unwrap();
        let mut x = 0u64;
        for i in 0..5_000_000u64 {
            x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(i));
        }
        assert!(thread_cpu_time(id).unwrap() > before);
    }

    fn current_thread() -> i32 {
        std::fs::read_link("/proc/thread-self")
            .ok()
            .and_then(|path| path.file_name()?.to_str()?.parse().ok())
            .expect("/proc/thread-self names the thread")
    }
}
