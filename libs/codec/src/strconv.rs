//! Go's `strconv` integer parsing, for options that parse numbers out of strings.

/// Go's `strconv.ParseUint(s, base, bits)`. Base 0 takes the base from the prefix (`0x`, `0o`,
/// `0b`, a leading `0` for octal) and allows underscores between digits.
pub fn parse_uint(s: &str, base: u32, bits: u32) -> Result<u64, String> {
    let syntax = || format!("`{s}` is not a number");
    let range = || {
        format!(
            "`{s}` is out of range: 0 to {}",
            if bits >= 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            }
        )
    };
    if s.is_empty() {
        return Err(syntax());
    }
    let base0 = base == 0;
    let bytes = s.as_bytes();
    let (base, digits) = if base0 {
        if bytes[0] == b'0' {
            match bytes.get(1) {
                Some(b'x' | b'X') if s.len() >= 3 => (16, &s[2..]),
                Some(b'o' | b'O') if s.len() >= 3 => (8, &s[2..]),
                Some(b'b' | b'B') if s.len() >= 3 => (2, &s[2..]),
                _ => (8, &s[1..]),
            }
        } else {
            (10, s)
        }
    } else {
        (base, s)
    };
    let max: u64 = if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    };
    let mut value: u64 = 0;
    let mut underscores = false;
    for c in digits.bytes() {
        let digit = match c {
            b'_' if base0 => {
                underscores = true;
                continue;
            }
            b'0'..=b'9' => u32::from(c - b'0'),
            b'a'..=b'z' => u32::from(c - b'a') + 10,
            b'A'..=b'Z' => u32::from(c - b'A') + 10,
            _ => return Err(syntax()),
        };
        if digit >= base {
            return Err(syntax());
        }
        value = value
            .checked_mul(u64::from(base))
            .and_then(|value| value.checked_add(u64::from(digit)))
            .filter(|&value| value <= max)
            .ok_or_else(range)?;
    }
    if underscores && !underscore_ok(s) {
        return Err(syntax());
    }
    Ok(value)
}

// Go's `underscoreOK`: underscores only between digits or between a base prefix and a digit.
fn underscore_ok(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut saw = b'^';
    let mut i = 0;
    if !bytes.is_empty() && (bytes[0] == b'-' || bytes[0] == b'+') {
        i = 1;
    }
    let mut hex = false;
    if bytes.len() - i >= 2 && bytes[i] == b'0' && matches!(bytes[i + 1] | 0x20, b'b' | b'o' | b'x')
    {
        hex = bytes[i + 1] | 0x20 == b'x';
        i += 2;
        saw = b'0';
    }
    while i < bytes.len() {
        let c = bytes[i];
        if c.is_ascii_digit() || (hex && (c | 0x20).is_ascii_lowercase() && (c | 0x20) <= b'f') {
            saw = b'0';
        } else if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
        } else {
            if saw == b'_' {
                return false;
            }
            saw = b'!';
        }
        i += 1;
    }
    saw != b'_'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_like_go() {
        let cases = [
            ("16", 16),
            ("0x10", 16),
            ("0X1f", 31),
            ("017", 15),
            ("0o17", 15),
            ("0b101", 5),
            ("0", 0),
            ("1_000", 1000),
            ("0x_10", 16),
            ("4294967295", 4294967295),
        ];
        for (text, value) in cases {
            assert_eq!(parse_uint(text, 0, 32), Ok(value), "{text}");
        }
        for text in [
            "",
            "-1",
            "+1",
            "0x",
            "08",
            "1__0",
            "_1",
            "1_",
            "4294967296",
            "0x1g",
            " 1",
            "0b2",
        ] {
            assert!(parse_uint(text, 0, 32).is_err(), "{text}");
        }
        assert!(parse_uint("1_0", 10, 32).is_err());
    }
}
