//! kernel TLS (kTLS), unstable and built only with `unstable-ktls`: what rustix does not
//! offer. A record of a type other than application data goes out with `sendmsg` and a
//! `TLS_SET_RECORD_TYPE` control message, and the kernel's own view of the TLS version decides
//! whether it can be handed new keys.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

use libc::c_void;

/// Whether the kernel re-keys a TLS 1.3 connection on a second `TLS_TX` or `TLS_RX`: Linux 6.14.
/// Older kernels answer `EBUSY` and break the connection silently, so they are refused here.
pub fn supports_key_update() -> bool {
    static SUPPORT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORT
        .get_or_init(|| kernel_version().is_some_and(|(major, minor)| (major, minor) >= (6, 14)))
}

fn kernel_version() -> Option<(u32, u32)> {
    let name = rustix::system::uname();
    let release = name.release().to_string_lossy();
    let mut parts = release.split(|c: char| !c.is_ascii_digit());
    let major = parts.find(|part| !part.is_empty())?.parse().ok()?;
    let minor = parts.find(|part| !part.is_empty())?.parse().ok()?;
    Some((major, minor))
}

/// Sends `data` as one record of `record_type` (an alert, a handshake message); returns how
/// much was sent. The socket may be non-blocking, in which case this can fail with
/// `WouldBlock`.
pub fn send_record(fd: BorrowedFd<'_>, record_type: u8, data: &[u8]) -> io::Result<usize> {
    // Room for one control message of one byte, aligned as `cmsghdr` wants.
    let mut control = [0u64; 4];
    // SAFETY: CMSG_SPACE and CMSG_LEN only compute sizes.
    let (space, length) = unsafe { (libc::CMSG_SPACE(1) as usize, libc::CMSG_LEN(1) as usize) };
    debug_assert!(space <= std::mem::size_of_val(&control));
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut c_void,
        iov_len: data.len(),
    };
    // SAFETY: an all-zero msghdr is valid, and musl's padding fields stay zero.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = space as _;
    // SAFETY: `message` points at `control`, which is large enough for one header and one byte
    // of data, so CMSG_FIRSTHDR is not null and CMSG_DATA stays inside `control`.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_TLS;
        (*header).cmsg_type = libc::TLS_SET_RECORD_TYPE;
        (*header).cmsg_len = length as _;
        *libc::CMSG_DATA(header) = record_type;
    }
    // SAFETY: every pointer in `message` refers to memory that outlives the call; the kernel
    // only reads from the iovec and the control buffer.
    let sent = unsafe { libc::sendmsg(fd.as_raw_fd(), &message, libc::MSG_NOSIGNAL) };
    if sent < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(sent as usize)
    }
}

/// Attaches the kernel's TLS upper layer protocol to a TCP socket: the first step before keys.
pub fn attach(fd: BorrowedFd<'_>) -> io::Result<()> {
    let name = b"tls";
    // SAFETY: `name` outlives the call and the kernel reads no more than the length given.
    let set = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_TCP,
            libc::TCP_ULP,
            name.as_ptr().cast(),
            name.len() as libc::socklen_t,
        )
    };
    if set == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Receives one record the kernel decrypted into `buf`: its type from the `TLS_GET_RECORD_TYPE`
/// control message (application data when there is none) and its length. A record that fails
/// to decrypt is `InvalidData`.
pub fn recv_record(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<(u8, usize)> {
    let mut control = [0u64; 4];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: an all-zero msghdr is valid, and musl's padding fields stay zero.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = std::mem::size_of_val(&control) as _;
    // SAFETY: `iov` and `control` outlive the call and `message` tells the kernel their sizes.
    let received = unsafe { libc::recvmsg(fd.as_raw_fd(), &mut message, 0) };
    if received < 0 {
        let error = io::Error::last_os_error();
        return Err(match error.raw_os_error() {
            Some(libc::EBADMSG) => {
                io::Error::new(io::ErrorKind::InvalidData, "tls: bad record MAC")
            }
            _ => error,
        });
    }
    if message.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated control message",
        ));
    }
    let mut kind = 23;
    // SAFETY: the kernel filled `msg_controllen` bytes of `control` with whole control
    // messages; CMSG_FIRSTHDR and CMSG_NXTHDR stay inside them and return null past the end.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_TLS
                && (*header).cmsg_type == libc::TLS_GET_RECORD_TYPE
                && (*header).cmsg_len as usize >= libc::CMSG_LEN(1) as usize
            {
                kind = *libc::CMSG_DATA(header);
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    Ok((kind, received as usize))
}

/// A TLS 1.3 cipher suite, as the kernel names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
}

/// Points the kernel at the TLS 1.3 keys for sending (`TLS_TX`) or receiving (`TLS_RX`). `iv` is
/// the record IV, whose first 4 bytes are the salt in TLS 1.3 (`TLS_MAX_IV_SIZE` leaves room for
/// the 12-byte nonce, which the kernel takes whole for ChaCha20). Setting keys again on a
/// connection the kernel already holds is a key update, which only Linux 6.14 does; the error
/// says so.
pub fn set_keys(
    fd: BorrowedFd<'_>,
    tx: bool,
    cipher: Cipher,
    key: &[u8],
    iv: &[u8; 12],
    sequence: u64,
) -> io::Result<()> {
    let (info, length) = crypto_info(cipher, key, iv, sequence)?;
    let option = if tx { libc::TLS_TX } else { libc::TLS_RX };
    // SAFETY: `info` outlives the call and the kernel is told the structure's length; it reads
    // no more than that.
    let set = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_TLS,
            option,
            info.as_ptr().cast(),
            length as libc::socklen_t,
        )
    };
    if set == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    Err(match error.raw_os_error() {
        // The kernel took the first keys already and will not take new ones before 6.14.
        Some(libc::EBUSY) if !supports_key_update() => io::Error::new(
            io::ErrorKind::Unsupported,
            "kernel TLS key update needs Linux 6.14 or later",
        ),
        _ => error,
    })
}

/// The kernel's key structure for `cipher`, in the bytes `setsockopt` takes, with its length.
fn crypto_info(
    cipher: Cipher,
    key: &[u8],
    iv: &[u8; 12],
    sequence: u64,
) -> io::Result<(Vec<u8>, usize)> {
    let rec_seq = sequence.to_be_bytes();
    let wrong = || io::Error::new(io::ErrorKind::InvalidInput, "key of the wrong length");
    let header = |cipher_type: u16| libc::tls_crypto_info {
        version: libc::TLS_1_3_VERSION,
        cipher_type,
    };
    Ok(match cipher {
        Cipher::Aes128Gcm => {
            let key: [u8; 16] = key.try_into().map_err(|_| wrong())?;
            let info = libc::tls12_crypto_info_aes_gcm_128 {
                info: header(libc::TLS_CIPHER_AES_GCM_128),
                iv: iv[4..].try_into().expect("8 bytes"),
                key,
                salt: iv[..4].try_into().expect("4 bytes"),
                rec_seq,
            };
            (bytes(&info), std::mem::size_of_val(&info))
        }
        Cipher::Aes256Gcm => {
            let key: [u8; 32] = key.try_into().map_err(|_| wrong())?;
            let info = libc::tls12_crypto_info_aes_gcm_256 {
                info: header(libc::TLS_CIPHER_AES_GCM_256),
                iv: iv[4..].try_into().expect("8 bytes"),
                key,
                salt: iv[..4].try_into().expect("4 bytes"),
                rec_seq,
            };
            (bytes(&info), std::mem::size_of_val(&info))
        }
        Cipher::Chacha20Poly1305 => {
            let key: [u8; 32] = key.try_into().map_err(|_| wrong())?;
            let info = libc::tls12_crypto_info_chacha20_poly1305 {
                info: header(libc::TLS_CIPHER_CHACHA20_POLY1305),
                iv: *iv,
                key,
                salt: [],
                rec_seq,
            };
            (bytes(&info), std::mem::size_of_val(&info))
        }
    })
}

/// The bytes of one of the kernel's key structures, which are plain integers and arrays of them.
fn bytes<T: Copy>(value: &T) -> Vec<u8> {
    // SAFETY: `T` is a plain structure of integers and arrays of them, so every byte of its
    // representation may be read, and the slice lives no longer than `value`.
    unsafe {
        std::slice::from_raw_parts((value as *const T).cast::<u8>(), std::mem::size_of::<T>())
    }
    .to_vec()
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_running_kernel_has_a_version() {
        assert!(super::kernel_version().is_some_and(|(major, _)| major >= 3));
    }
}
