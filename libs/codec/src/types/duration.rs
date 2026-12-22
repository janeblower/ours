use std::fmt;

use ours_json::{Node, Value};

use crate::{Cx, Decode, Encode, Result};

const EXAMPLE: &str = "write it as 30s, 5m or 1h30m";

const NANOSECOND: u64 = 1;
const MICROSECOND: u64 = 1000 * NANOSECOND;
const MILLISECOND: u64 = 1000 * MICROSECOND;
const SECOND: u64 = 1000 * MILLISECOND;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

/// `badoption.Duration`: a Go duration string such as `"1h30m"` or `"1.5d"`, in nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Duration(pub i64);

impl Duration {
    pub fn from_secs(secs: i64) -> Self {
        Duration(secs.saturating_mul(SECOND as i64))
    }

    pub fn as_nanos(&self) -> i64 {
        self.0
    }

    /// The duration when it is positive; zero or less leaves it unset.
    pub fn positive(&self) -> Option<std::time::Duration> {
        u64::try_from(self.0)
            .ok()
            .filter(|&nanos| nanos > 0)
            .map(std::time::Duration::from_nanos)
    }

    /// Go's `time.ParseDuration`, with the `d` unit sing-box adds.
    pub fn parse(text: &str) -> Result<Self, String> {
        let invalid = || format!("{} is not a duration: {EXAMPLE}", quote(text));
        let mut s = text.as_bytes();
        let mut neg = false;
        if let Some(&c) = s.first()
            && (c == b'-' || c == b'+')
        {
            neg = c == b'-';
            s = &s[1..];
        }
        if s == b"0" {
            return Ok(Duration(0));
        }
        if s.is_empty() {
            return Err(invalid());
        }
        let mut total: u64 = 0;
        while !s.is_empty() {
            if !(s[0] == b'.' || s[0].is_ascii_digit()) {
                return Err(invalid());
            }
            let before = s.len();
            let (mut v, rest) = leading_int(s).ok_or_else(invalid)?;
            s = rest;
            let pre = before != s.len();
            let mut post = false;
            let (mut f, mut scale) = (0u64, 1f64);
            if s.first() == Some(&b'.') {
                s = &s[1..];
                let before = s.len();
                let (fraction, fraction_scale, rest) = leading_fraction(s);
                f = fraction;
                scale = fraction_scale;
                s = rest;
                post = before != s.len();
            }
            if !pre && !post {
                return Err(invalid());
            }
            let unit_len = s
                .iter()
                .position(|&c| c == b'.' || c.is_ascii_digit())
                .unwrap_or(s.len());
            if unit_len == 0 {
                return Err(format!("{} has no unit: {EXAMPLE}", quote(text)));
            }
            let unit_text = String::from_utf8_lossy(&s[..unit_len]).into_owned();
            s = &s[unit_len..];
            let unit = match unit_text.as_str() {
                "ns" => NANOSECOND,
                "us" | "\u{b5}s" | "\u{3bc}s" => MICROSECOND,
                "ms" => MILLISECOND,
                "s" => SECOND,
                "m" => MINUTE,
                "h" => HOUR,
                "d" => DAY,
                _ => {
                    return Err(format!(
                        "{}: unknown unit {}; the units are ns, us, ms, s, m, h and d",
                        quote(text),
                        quote(&unit_text)
                    ));
                }
            };
            if v > (1u64 << 63) / unit {
                return Err(invalid());
            }
            v *= unit;
            if f > 0 {
                v += (f as f64 * (unit as f64 / scale)) as u64;
                if v > 1 << 63 {
                    return Err(invalid());
                }
            }
            total += v;
            if total > 1 << 63 {
                return Err(invalid());
            }
        }
        if neg {
            return Ok(Duration((total as i64).wrapping_neg()));
        }
        if total > (1 << 63) - 1 {
            return Err(invalid());
        }
        Ok(Duration(total as i64))
    }
}

fn leading_int(s: &[u8]) -> Option<(u64, &[u8])> {
    let mut x: u64 = 0;
    let mut i = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        if x > (1 << 63) / 10 {
            return None;
        }
        x = x * 10 + u64::from(s[i] - b'0');
        if x > 1 << 63 {
            return None;
        }
        i += 1;
    }
    Some((x, &s[i..]))
}

fn leading_fraction(s: &[u8]) -> (u64, f64, &[u8]) {
    let mut x: u64 = 0;
    let mut scale = 1f64;
    let mut overflow = false;
    let mut i = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        if !overflow {
            if x > ((1 << 63) - 1) / 10 {
                overflow = true;
            } else {
                let y = x * 10 + u64::from(s[i] - b'0');
                if y > 1 << 63 {
                    overflow = true;
                } else {
                    x = y;
                    scale *= 10.0;
                }
            }
        }
        i += 1;
    }
    (x, scale, &s[i..])
}

fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
            out.push(c);
        } else if (c as u32) < 0x20 || (c as u32) >= 0x80 {
            out.push_str(&c.escape_unicode().to_string());
        } else {
            out.push(c);
        }
    }
    out.push('"');
    out
}

/// Go's `time.Duration.String`: `"1h0m0s"`, `"1.5s"`, `"300ms"`, `"0s"`.
impl fmt::Display for Duration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let neg = self.0 < 0;
        let mut u = self.0.unsigned_abs();
        let mut out: Vec<u8> = Vec::with_capacity(32);
        // Built backwards, as Go does.
        if u < SECOND {
            out.push(b's');
            let precision = match u {
                0 => {
                    return f.write_str(if neg { "-0s" } else { "0s" });
                }
                u if u < MICROSECOND => {
                    out.push(b'n');
                    0
                }
                u if u < MILLISECOND => {
                    out.extend("\u{b5}".bytes().rev());
                    3
                }
                _ => {
                    out.push(b'm');
                    6
                }
            };
            u = push_fraction(&mut out, u, precision);
            push_int(&mut out, u);
        } else {
            out.push(b's');
            u = push_fraction(&mut out, u, 9);
            push_int(&mut out, u % 60);
            u /= 60;
            if u > 0 {
                out.push(b'm');
                push_int(&mut out, u % 60);
                u /= 60;
                if u > 0 {
                    out.push(b'h');
                    push_int(&mut out, u);
                }
            }
        }
        if neg {
            out.push(b'-');
        }
        out.reverse();
        f.write_str(&String::from_utf8_lossy(&out))
    }
}

fn push_fraction(out: &mut Vec<u8>, mut v: u64, precision: u32) -> u64 {
    let mut print = false;
    for _ in 0..precision {
        let digit = (v % 10) as u8;
        print = print || digit != 0;
        if print {
            out.push(b'0' + digit);
        }
        v /= 10;
    }
    if print {
        out.push(b'.');
    }
    v
}

fn push_int(out: &mut Vec<u8>, mut v: u64) {
    if v == 0 {
        out.push(b'0');
        return;
    }
    while v > 0 {
        out.push(b'0' + (v % 10) as u8);
        v /= 10;
    }
}

// `null` reaches Go's UnmarshalJSON as an empty string, which is not a duration.
impl Decode for Duration {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let text = match &node.value {
            Value::String(text) => text.as_str(),
            Value::Null => "",
            other => {
                return Err(cx.error(
                    node,
                    format_args!(
                        "expected a duration, found {}: {EXAMPLE}",
                        crate::value_word(other)
                    ),
                ));
            }
        };
        *self = Duration::parse(text).map_err(|message| cx.error(node, message))?;
        // A negative timeout or interval would be taken as none at all.
        if self.0 < 0 {
            return Err(cx.error(
                node,
                format_args!("{} is negative: a duration is 0 or more", quote(text)),
            ));
        }
        Ok(())
    }
}

impl Encode for Duration {
    fn encode(&self) -> Value {
        Value::String(self.to_string())
    }

    fn is_empty_value(&self) -> bool {
        self.0 == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_like_go() {
        let cases = [
            ("0", 0),
            ("-0", 0),
            ("5s", 5 * SECOND as i64),
            ("1.5h", (HOUR + 30 * MINUTE) as i64),
            ("1d", DAY as i64),
            ("1.5d", 36 * HOUR as i64),
            ("2h45m", (2 * HOUR + 45 * MINUTE) as i64),
            ("-1.5s", -1_500_000_000),
            ("+3ms", 3_000_000),
            (".5s", 500_000_000),
            ("1.s", SECOND as i64),
            ("10us", 10_000),
            ("10\u{b5}s", 10_000),
            ("10\u{3bc}s", 10_000),
            ("9223372036854775807ns", i64::MAX),
            ("-9223372036854775808ns", i64::MIN),
        ];
        for (text, nanos) in cases {
            assert_eq!(Duration::parse(text), Ok(Duration(nanos)), "{text}");
        }
        for text in [
            "",
            "5",
            "s",
            ".s",
            "1.5",
            "1x",
            "9223372036854775808ns",
            "1e3s",
            "--1s",
            " 1s",
        ] {
            assert!(Duration::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn format_like_go() {
        let cases = [
            (0, "0s"),
            (1, "1ns"),
            (1_100, "1.1\u{b5}s"),
            (2_200_000, "2.2ms"),
            (3_300_000_000, "3.3s"),
            ((4 * MINUTE + 5 * SECOND) as i64, "4m5s"),
            ((4 * MINUTE + 5_001 * MILLISECOND) as i64, "4m5.001s"),
            (
                (5 * HOUR + 6 * MINUTE + 7_001 * MILLISECOND) as i64,
                "5h6m7.001s",
            ),
            ((8 * MINUTE) as i64 + 1, "8m0.000000001s"),
            (DAY as i64, "24h0m0s"),
            (300 * SECOND as i64, "5m0s"),
            (i64::MAX, "2562047h47m16.854775807s"),
            (i64::MIN, "-2562047h47m16.854775808s"),
            (-1, "-1ns"),
        ];
        for (nanos, text) in cases {
            assert_eq!(Duration(nanos).to_string(), text, "{nanos}");
        }
    }
}
