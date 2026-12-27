//! kernel TLS (kTLS), unstable and built only with `unstable-ktls`: what rustix does not
//! offer. A record of a type other than application data goes out with `sendmsg` and a
//! `TLS_SET_RECORD_TYPE` control message, and the kernel's own view of the TLS version decides
//! whether it can be handed new keys.

use std::io::{self, IoSlice};
use std::os::fd::{AsRawFd, BorrowedFd};

use ours_sys::{Control, cmsg};
use socket2::{MsgHdr, SockRef};
use zeroize::Zeroize;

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
    let mut control = [0; cmsg::space(1)];
    cmsg::put(
        &mut control,
        libc::SOL_TLS,
        libc::TLS_SET_RECORD_TYPE,
        &[record_type],
    );
    let data = [IoSlice::new(data)];
    let message = MsgHdr::new().with_buffers(&data).with_control(&control);
    SockRef::from(&fd).sendmsg(&message, libc::MSG_NOSIGNAL)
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
    let mut control = Control::<{ cmsg::space(1) }>::default();
    let message = ours_sys::recvmsg(fd, buf, &mut control, 0).map_err(|error| {
        match error.raw_os_error() {
            Some(libc::EBADMSG) => {
                io::Error::new(io::ErrorKind::InvalidData, "tls: bad record MAC")
            }
            _ => error,
        }
    })?;
    if message.flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated control message",
        ));
    }
    let kind = cmsg::messages(&control.0[..message.control_len])
        .filter(|&(level, kind, _)| level == libc::SOL_TLS && kind == libc::TLS_GET_RECORD_TYPE)
        .find_map(|(_, _, data)| data.first().copied())
        .unwrap_or(23);
    Ok((kind, message.len))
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
    let option = if tx { libc::TLS_TX } else { libc::TLS_RX };
    let rec_seq = sequence.to_be_bytes();
    let wrong = || io::Error::new(io::ErrorKind::InvalidInput, "key of the wrong length");
    let header = |cipher_type: u16| libc::tls_crypto_info {
        version: libc::TLS_1_3_VERSION,
        cipher_type,
    };
    // The key is wiped from each structure once the kernel has its own copy.
    let set = match cipher {
        Cipher::Aes128Gcm => {
            let mut info = libc::tls12_crypto_info_aes_gcm_128 {
                info: header(libc::TLS_CIPHER_AES_GCM_128),
                iv: iv[4..].try_into().expect("8 bytes"),
                key: key.try_into().map_err(|_| wrong())?,
                salt: iv[..4].try_into().expect("4 bytes"),
                rec_seq,
            };
            let set = set_option(fd, option, &info);
            info.key.zeroize();
            set
        }
        Cipher::Aes256Gcm => {
            let mut info = libc::tls12_crypto_info_aes_gcm_256 {
                info: header(libc::TLS_CIPHER_AES_GCM_256),
                iv: iv[4..].try_into().expect("8 bytes"),
                key: key.try_into().map_err(|_| wrong())?,
                salt: iv[..4].try_into().expect("4 bytes"),
                rec_seq,
            };
            let set = set_option(fd, option, &info);
            info.key.zeroize();
            set
        }
        Cipher::Chacha20Poly1305 => {
            let mut info = libc::tls12_crypto_info_chacha20_poly1305 {
                info: header(libc::TLS_CIPHER_CHACHA20_POLY1305),
                iv: *iv,
                key: key.try_into().map_err(|_| wrong())?,
                salt: [],
                rec_seq,
            };
            let set = set_option(fd, option, &info);
            info.key.zeroize();
            set
        }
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

/// Hands the kernel's key structure `info` to the `SOL_TLS` option `option`.
fn set_option<T>(fd: BorrowedFd<'_>, option: libc::c_int, info: &T) -> libc::c_int {
    // SAFETY: `info` outlives the call and the kernel is told its size; it reads no more.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_TLS,
            option,
            (info as *const T).cast(),
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_running_kernel_has_a_version() {
        assert!(super::kernel_version().is_some_and(|(major, _)| major >= 3));
    }

    #[test]
    fn a_key_of_the_wrong_length_never_reaches_the_kernel() {
        use super::{Cipher, set_keys};
        use std::os::fd::AsFd;
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        for (cipher, len) in [
            (Cipher::Aes128Gcm, 16),
            (Cipher::Aes256Gcm, 32),
            (Cipher::Chacha20Poly1305, 32),
        ] {
            let set = |len| set_keys(socket.as_fd(), true, cipher, &vec![0; len], &[0; 12], 0);
            for wrong in [0, len - 1, len + 1] {
                assert_eq!(
                    set(wrong).unwrap_err().kind(),
                    std::io::ErrorKind::InvalidInput,
                    "{cipher:?}, {wrong} bytes"
                );
            }
            // A listening socket takes no keys: this refusal is the kernel's.
            assert!(set(len).unwrap_err().raw_os_error().is_some(), "{cipher:?}");
        }
    }
}
