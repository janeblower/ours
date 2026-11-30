//! Wire helpers shared by the inbound and outbound, in Go's `net/http` spelling.

/// Writes `text` as a folded-free header value, refusing what would start a line of its own.
pub fn valid_header(name: &str, value: &str) -> bool {
    let name_ok = !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte));
    let value_ok = !value
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0);
    name_ok && value_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_lines_are_checked() {
        assert!(valid_header("X-Test", "a"));
        assert!(valid_header("Proxy-Authorization", "Basic dXNlcjpwYXNz"));
        assert!(!valid_header("X Test", "a"));
        assert!(!valid_header("X-Test", "a\r\nInjected: 1"));
        assert!(!valid_header("", "a"));
    }
}
