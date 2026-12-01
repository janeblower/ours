//! UUIDs as text, read as gofrs `uuid.FromString` (v5.5.1) reads them: what sing-box takes a
//! user's `uuid` with.

/// Canonical, 32 digits, either in braces, either after a `urn:uuid:` in lower case.
pub fn parse(text: &str) -> Option<[u8; 16]> {
    const DASHES: [usize; 4] = [8, 13, 18, 23];
    let bytes = text.as_bytes();
    let inner = match bytes.len() {
        32 | 36 => bytes,
        34 | 38 => bytes.strip_prefix(b"{")?.strip_suffix(b"}")?,
        41 | 45 => bytes.strip_prefix(b"urn:uuid:")?,
        _ => return None,
    };
    let mut digits = [0u8; 32];
    if inner.len() == 36 {
        if DASHES.iter().any(|&at| inner[at] != b'-') {
            return None;
        }
        let kept = (0..36).filter(|at| !DASHES.contains(at));
        for (digit, at) in digits.iter_mut().zip(kept) {
            *digit = inner[at];
        }
    } else {
        digits.copy_from_slice(inner);
    }
    let mut uuid = [0u8; 16];
    for (byte, pair) in uuid.iter_mut().zip(digits.chunks(2)) {
        let digit = |c: u8| char::from(c).to_digit(16);
        *byte = ((digit(pair[0])? << 4) | digit(pair[1])?) as u8;
    }
    Some(uuid)
}

/// The canonical form, in lower case.
pub fn format(uuid: &[u8; 16]) -> String {
    let mut text = String::with_capacity(36);
    for (index, byte) in uuid.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        text.push_str(&format!("{byte:02x}"));
    }
    text
}
