//! The base64 the proxy uses, standard alphabet with padding, as Go's `base64.StdEncoding`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

pub fn encode(data: &[u8]) -> String {
    STANDARD.encode(data)
}

pub fn decode(text: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_as_go_does() {
        assert_eq!(encode(b""), "");
        assert_eq!(encode(b"f"), "Zg==");
        assert_eq!(encode(b"fo"), "Zm8=");
        assert_eq!(encode(b"foo"), "Zm9v");
        assert_eq!(encode(b"foob"), "Zm9vYg==");
        assert_eq!(encode(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(encode(&[0xff, 0xfe, 0xfd]), "//79");
    }

    #[test]
    fn decodes_what_it_encodes() {
        for data in [
            &b""[..],
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"user:pass",
            &[0xff, 0xfe, 0xfd],
        ] {
            assert_eq!(decode(&encode(data)).as_deref(), Some(data));
        }
        assert_eq!(decode("dXNlcjpwYXNz"), Some(b"user:pass".to_vec()));
    }

    #[test]
    fn refuses_what_go_refuses() {
        for text in [
            "Zg", "Zg=", "Z===", "=Zg=", "Zg==Zg==", "Zm9v!", "Zm 9v", "Zm9v\n", "Zh==",
        ] {
            assert!(decode(text).is_none(), "{text:?}");
        }
    }
}
