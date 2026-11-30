use ours_json::{Node, Number, Value};

use crate::{Cx, Decode, Encode, Result, strconv};

const KIB: u64 = 1 << 10;
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
const TIB: u64 = 1 << 40;
const PIB: u64 = 1 << 50;
const EIB: u64 = 1 << 60;
const KB: u64 = 1000;
const MB: u64 = KB * 1000;
const GB: u64 = MB * 1000;
const TB: u64 = GB * 1000;
const PB: u64 = TB * 1000;
const EB: u64 = PB * 1000;

const UNIT_VALUES: &[(&str, u64)] = &[
    ("b", 1),
    ("k", KB),
    ("kb", KB),
    ("ki", KIB),
    ("kib", KIB),
    ("m", MB),
    ("mb", MB),
    ("mi", MIB),
    ("mib", MIB),
    ("g", GB),
    ("gb", GB),
    ("gi", GIB),
    ("gib", GIB),
    ("t", TB),
    ("tb", TB),
    ("ti", TIB),
    ("tib", TIB),
    ("p", PB),
    ("pb", PB),
    ("pi", PIB),
    ("pib", PIB),
    ("e", EB),
    ("eb", EB),
    ("ei", EIB),
    ("eib", EIB),
];

const MEMORY_UNIT_VALUES: &[(&str, u64)] = &[
    ("b", 1),
    ("k", KIB),
    ("kb", KIB),
    ("m", MIB),
    ("mb", MIB),
    ("g", GIB),
    ("gb", GIB),
    ("t", TIB),
    ("tb", TIB),
    ("p", PIB),
    ("pb", PIB),
    ("e", EIB),
    ("eb", EIB),
];

const NETWORK_UNIT_VALUES: &[(&str, u64)] = &[
    ("Bps", 1),
    ("Kbps", KB / 8),
    ("KBps", KB),
    ("Mbps", MB / 8),
    ("MBps", MB),
    ("Gbps", GB / 8),
    ("GBps", GB),
    ("Tbps", TB / 8),
    ("TBps", TB),
    ("Pbps", PB / 8),
    ("PBps", PB),
    ("Ebps", EB / 8),
    ("EBps", EB),
];

/// A byte count as written: a plain number, or a number with a unit, which it encodes back with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawBytes {
    pub value: u64,
    /// The unit exactly as written, spaces and case included; empty for a plain number.
    pub unit: String,
    pub unit_value: u64,
}

impl Default for RawBytes {
    fn default() -> Self {
        RawBytes {
            value: 0,
            unit: String::new(),
            unit_value: 1,
        }
    }
}

impl RawBytes {
    fn parse(
        node: &Node,
        cx: &mut Cx,
        units: &[(&str, u64)],
        case_sensitive: bool,
    ) -> Result<Self> {
        // A plain `json.Unmarshal` into int64 first: `null` is zero and negatives wrap.
        let mut int: i64 = 0;
        if int.decode(node, cx).is_ok() {
            return Ok(RawBytes {
                value: int as u64,
                unit: String::new(),
                unit_value: 1,
            });
        }
        let mut text = String::new();
        text.decode(node, cx)?;
        let unit_index = text
            .char_indices()
            .find(|(_, c)| !c.is_ascii_digit())
            .map_or(0, |(index, _)| index);
        if unit_index == 0 {
            return Err(cx.error(node, format_args!("invalid format: {text}")));
        }
        let digits = &text[..unit_index];
        let value = strconv::parse_uint(digits, 10, 64)
            .map_err(|message| cx.error(node, format_args!("parse {digits}: {message}")))?;
        let raw_unit = &text[unit_index..];
        let unit = if case_sensitive {
            raw_unit.trim().to_string()
        } else {
            go_to_lower(raw_unit).trim().to_string()
        };
        let unit_value = units
            .iter()
            .find(|(name, _)| *name == unit)
            .map(|&(_, value)| value)
            .ok_or_else(|| cx.error(node, format_args!("unsupported unit: {raw_unit}")))?;
        Ok(RawBytes {
            value: value.wrapping_mul(unit_value),
            unit: raw_unit.to_string(),
            unit_value,
        })
    }

    fn encode(&self) -> Value {
        if self.unit.is_empty() {
            Value::Number(Number::from(self.value))
        } else {
            Value::String(format!("{}{}", self.value / self.unit_value, self.unit))
        }
    }
}

// Go's `strings.ToLower` maps U+0130 to a plain `i`; every other rune lowers to one rune in both.
fn go_to_lower(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c == '\u{130}' {
                'i'
            } else {
                c.to_lowercase().next().unwrap_or(c)
            }
        })
        .collect()
}

macro_rules! byte_format {
    ($($(#[$meta:meta])* $name:ident;)*) => {$(
        $(#[$meta])*
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct $name(pub RawBytes);

        impl $name {
            pub fn value(&self) -> u64 {
                self.0.value
            }
        }

        impl Encode for $name {
            fn encode(&self) -> Value {
                self.0.encode()
            }
        }
    )*};
}

byte_format! {
    /// `byteformats.Bytes`: decimal units (`kb` is 1000), case-insensitive.
    Bytes;
    /// `byteformats.MemoryBytes`: binary units (`kb` is 1024), case-insensitive.
    MemoryBytes;
    /// `byteformats.NetworkBytes`: bit and byte rates (`Mbps`, `MBps`), case-sensitive.
    NetworkBytes;
    /// `byteformats.NetworkBytesCompat`: a network rate, or else a `Bytes` value.
    NetworkBytesCompat;
}

impl Decode for Bytes {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        self.0 = RawBytes::parse(node, cx, UNIT_VALUES, false)?;
        Ok(())
    }
}

impl Decode for MemoryBytes {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        self.0 = RawBytes::parse(node, cx, MEMORY_UNIT_VALUES, false)?;
        Ok(())
    }
}

impl Decode for NetworkBytes {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        self.0 = RawBytes::parse(node, cx, NETWORK_UNIT_VALUES, true)?;
        Ok(())
    }
}

impl Decode for NetworkBytesCompat {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        match RawBytes::parse(node, cx, NETWORK_UNIT_VALUES, true) {
            Ok(raw) => self.0 = raw,
            Err(error) => {
                self.0 = RawBytes::parse(node, cx, UNIT_VALUES, false).map_err(|_| error)?
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode_new;

    fn memory(text: &str) -> Result<MemoryBytes> {
        decode_new(&ours_json::parse(text.as_bytes()).unwrap(), &mut Cx::new())
    }

    #[test]
    fn units() {
        let value = memory(r#""10 MB""#).unwrap();
        assert_eq!(value.value(), 10 * MIB);
        assert_eq!(value.encode(), Value::String("10 MB".into()));
        assert_eq!(memory("-1").unwrap().value(), u64::MAX);
        assert_eq!(memory("null").unwrap().value(), 0);
        assert_eq!(memory(r#""1İB""#).map(|value| value.value()).ok(), None);
        for bad in [
            r#""MB""#,
            r#""10""#,
            r#""10 XB""#,
            "1.5",
            "true",
            r#""99999999999999999999b""#,
        ] {
            assert!(memory(bad).is_err(), "{bad}");
        }
        let compat: NetworkBytesCompat =
            decode_new(&ours_json::parse(br#""8 mb""#).unwrap(), &mut Cx::new()).unwrap();
        assert_eq!(compat.value(), 8 * MB);
        let bytes: Bytes = decode_new(
            &ours_json::parse("\"1M\u{130}\"".as_bytes()).unwrap(),
            &mut Cx::new(),
        )
        .unwrap();
        assert_eq!(bytes.value(), MIB);
        let network: NetworkBytesCompat =
            decode_new(&ours_json::parse(br#""8 Mbps""#).unwrap(), &mut Cx::new()).unwrap();
        assert_eq!(network.value(), MB);
    }
}
