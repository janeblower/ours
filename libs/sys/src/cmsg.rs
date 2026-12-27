//! Control messages in the bytes `recvmsg` fills and `sendmsg` reads, laid out as Linux does:
//! `cmsghdr { cmsg_len: usize, cmsg_level: i32, cmsg_type: i32 }` and its data, each message
//! starting at a multiple of `usize`.
//!
//! Written after the control messages of the nix crate: Copyright (c) 2015 Carl Lerche + nix-rust
//! Authors; MIT, see `LICENSES/nix.txt` and `NOTICE`.

const ALIGN: usize = size_of::<usize>();
const HEADER: usize = align(size_of::<usize>() + 8);

const fn align(len: usize) -> usize {
    (len + ALIGN - 1) & !(ALIGN - 1)
}

/// `CMSG_SPACE`: the room a message of `len` data bytes takes.
pub const fn space(len: usize) -> usize {
    HEADER + align(len)
}

/// The messages in `control` as level, type and data. A length that runs past the bytes or
/// short of a header ends them: what the kernel truncated is not read.
pub fn messages(control: &[u8]) -> impl Iterator<Item = (i32, i32, &[u8])> {
    let mut rest = control;
    std::iter::from_fn(move || {
        let header = rest.get(..HEADER)?;
        let len = usize::from_ne_bytes(header[..ALIGN].try_into().ok()?);
        let level = i32::from_ne_bytes(header[ALIGN..ALIGN + 4].try_into().ok()?);
        let kind = i32::from_ne_bytes(header[ALIGN + 4..ALIGN + 8].try_into().ok()?);
        let data = rest.get(HEADER..len)?;
        rest = rest.get(align(len)..).unwrap_or_default();
        Some((level, kind, data))
    })
}

/// Writes one message of `data` at the start of `control`; the bytes it took.
pub fn put(control: &mut [u8], level: i32, kind: i32, data: &[u8]) -> usize {
    let len = HEADER + data.len();
    control[..ALIGN].copy_from_slice(&len.to_ne_bytes());
    control[ALIGN..ALIGN + 4].copy_from_slice(&level.to_ne_bytes());
    control[ALIGN + 4..ALIGN + 8].copy_from_slice(&kind.to_ne_bytes());
    control[HEADER..len].copy_from_slice(data);
    control[len..space(data.len())].fill(0);
    space(data.len())
}

/// The first 4 bytes of `data` as a native `int`.
pub fn int(data: &[u8]) -> Option<i32> {
    Some(i32::from_ne_bytes(data.get(..4)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_layout_is_libc_s() {
        for len in 0..=33 {
            // SAFETY: both only compute a size.
            let (room, used) = unsafe {
                (
                    libc::CMSG_SPACE(len as libc::c_uint),
                    libc::CMSG_LEN(len as libc::c_uint),
                )
            };
            assert_eq!(space(len), room as usize, "{len} bytes");
            assert_eq!(HEADER + len, used as usize, "{len} bytes");
        }
        assert_eq!(size_of::<libc::cmsghdr>(), HEADER);
    }

    #[test]
    fn messages_read_back_and_a_truncated_one_is_not_read() {
        let mut control = [0u8; space(4) + space(12) + space(16)];
        let mut at = put(&mut control, 17, 104, &1400i32.to_ne_bytes());
        at += put(&mut control[at..], 0, 8, &[1; 12]);
        let full = at + put(&mut control[at..], 41, 50, &[2; 16]);
        let read: Vec<_> = messages(&control[..full]).collect();
        assert_eq!(
            read,
            [
                (17, 104, &1400i32.to_ne_bytes()[..]),
                (0, 8, &[1; 12][..]),
                (41, 50, &[2; 16][..])
            ]
        );
        assert_eq!(int(read[0].2), Some(1400));
        // The kernel cut the last message short: its length runs past what was filled.
        assert_eq!(messages(&control[..full - 4]).count(), 2);
        // A length shorter than a header ends the walk rather than looping.
        let mut bad = control;
        bad[..ALIGN].copy_from_slice(&3usize.to_ne_bytes());
        assert_eq!(messages(&bad).count(), 0);
        assert_eq!(messages(&[]).count(), 0);
    }
}
