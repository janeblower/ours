//! A TUN device: opening a queue of it and the ioctls that set its offloads. Reading and writing
//! the descriptor is safe code elsewhere.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use libc::{TUNSETIFF, TUNSETOFFLOAD, TUNSETVNETHDRSZ, c_int, c_short, c_ulong};

pub const IFF_TUN: c_short = 0x0001;
pub const IFF_NO_PI: c_short = 0x1000;
pub const IFF_MULTI_QUEUE: c_short = 0x0100;
pub const IFF_VNET_HDR: c_short = 0x4000;

pub const TUN_F_CSUM: u32 = 0x01;
pub const TUN_F_TSO4: u32 = 0x02;
pub const TUN_F_TSO6: u32 = 0x04;
pub const TUN_F_TSO_ECN: u32 = 0x08;
pub const TUN_F_USO4: u32 = 0x20;
pub const TUN_F_USO6: u32 = 0x40;

#[repr(C)]
struct IfReq {
    name: [u8; libc::IFNAMSIZ],
    flags: c_short,
    padding: [u8; 22],
}

/// Opens a queue of the TUN device `name` (an empty name lets the kernel choose), creating the
/// device if it does not exist; the queue is non-blocking. Returns it with the device's name.
pub fn open(name: &str, flags: c_short) -> io::Result<(OwnedFd, String)> {
    if name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "an interface name is at most 15 bytes",
        ));
    }
    // SAFETY: the path is a NUL-terminated literal and the flags are plain values.
    let fd = unsafe {
        libc::open(
            c"/dev/net/tun".as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `open` returned a descriptor nothing else owns.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut request = IfReq {
        name: [0; libc::IFNAMSIZ],
        flags,
        padding: [0; 22],
    };
    request.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: TUNSETIFF reads and writes a `struct ifreq`, which `IfReq` lays out and outlives
    // the call.
    if unsafe { libc::ioctl(owned.as_raw_fd(), TUNSETIFF, &mut request as *mut IfReq) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let name = CStr::from_bytes_until_nul(&request.name)
        .map_err(io::Error::other)?
        .to_string_lossy()
        .into_owned();
    Ok((owned, name))
}

/// Which offloads the kernel may hand this device's packets with (`TUN_F_*`).
pub fn set_offload(fd: BorrowedFd<'_>, flags: u32) -> io::Result<()> {
    // SAFETY: TUNSETOFFLOAD takes its argument by value.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETOFFLOAD, c_ulong::from(flags)) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The length of the virtio header before every packet.
pub fn set_vnet_hdr_size(fd: BorrowedFd<'_>, size: c_int) -> io::Result<()> {
    // SAFETY: TUNSETVNETHDRSZ reads an `int` through the pointer, which outlives the call.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETVNETHDRSZ, &size as *const c_int) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    #[test]
    fn a_request_has_the_room_and_the_layout_of_an_ifreq() {
        assert!(size_of::<IfReq>() >= size_of::<libc::ifreq>());
        assert_eq!(std::mem::offset_of!(IfReq, flags), libc::IFNAMSIZ);
        assert_eq!(
            [IFF_TUN, IFF_NO_PI, IFF_MULTI_QUEUE, IFF_VNET_HDR],
            [
                libc::IFF_TUN as c_short,
                libc::IFF_NO_PI as c_short,
                libc::IFF_MULTI_QUEUE as c_short,
                libc::IFF_VNET_HDR as c_short
            ]
        );
    }

    #[test]
    fn a_name_with_no_room_for_its_nul_is_refused() {
        let error = open(&"x".repeat(libc::IFNAMSIZ), IFF_TUN).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn a_descriptor_that_is_no_device_is_an_error() {
        let file = std::fs::File::open("/dev/null").unwrap();
        assert!(set_offload(file.as_fd(), TUN_F_CSUM).is_err());
        assert!(set_vnet_hdr_size(file.as_fd(), 10).is_err());
    }
}
