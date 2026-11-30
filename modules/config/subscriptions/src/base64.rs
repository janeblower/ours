use base64::Engine as _;
use base64::alphabet::{STANDARD, URL_SAFE};
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

/// Go's raw encodings, which do not insist that the bits after the last byte are zero.
const CONFIG: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_allow_trailing_bits(true)
    .with_decode_padding_mode(DecodePaddingMode::RequireNone);
const STANDARD_NO_PAD: GeneralPurpose = GeneralPurpose::new(&STANDARD, CONFIG);
const URL_SAFE_NO_PAD: GeneralPurpose = GeneralPurpose::new(&URL_SAFE, CONFIG);

/// Decodes the base64 a subscription or a part of a link may be wrapped in: standard or URL-safe,
/// padded or not, with line breaks, and with the `+` a query string turned into a space. `None`
/// when it is not base64.
pub fn decode_base64(content: &str) -> Option<Vec<u8>> {
    let stripped: String = content
        .trim()
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\t'))
        .collect();
    let stripped = stripped.trim_end_matches('=');
    if stripped.is_empty() {
        return None;
    }
    let candidates = [
        (&STANDARD_NO_PAD, stripped.to_string()),
        (&URL_SAFE_NO_PAD, stripped.to_string()),
        (&STANDARD_NO_PAD, stripped.replace(' ', "+")),
        (&URL_SAFE_NO_PAD, stripped.replace(' ', "-")),
    ];
    candidates
        .into_iter()
        .find_map(|(engine, text)| engine.decode(text).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variants() {
        assert_eq!(decode_base64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_base64("aGVs\nbG8").unwrap(), b"hello");
        assert_eq!(decode_base64("-_8").unwrap(), [0xfb, 0xff]);
        assert_eq!(decode_base64("+/8").unwrap(), [0xfb, 0xff]);
        assert_eq!(
            decode_base64("/ /+").unwrap(),
            decode_base64("/+/+").unwrap()
        );
        assert!(decode_base64("vless://x").is_none());
        assert!(decode_base64("").is_none());
    }
}
