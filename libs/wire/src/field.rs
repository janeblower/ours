//! The field lines of an HTTP/1 response head as Go's `net/textproto` reads them.

const BLANK: [char; 2] = [' ', '\t'];

/// Adds `line`, without its line end, to `fields`. A name keeps the spaces before its colon, so
/// `Content-Length : 5` frames nothing; a line that starts with a blank continues the last value.
pub fn push(fields: &mut Vec<(String, String)>, line: &str) -> Result<(), String> {
    let malformed = || format!("malformed MIME header line: {}", line.escape_debug());
    if line.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
        return Err(malformed());
    }
    if line.starts_with(BLANK) {
        let (_, value) = fields.last_mut().ok_or_else(malformed)?;
        value.push(' ');
        value.push_str(line.trim_matches(BLANK));
        value.truncate(value.trim_end_matches(BLANK).len());
        if value.starts_with(' ') {
            value.remove(0);
        }
        return Ok(());
    }
    let (name, value) = line.split_once(':').ok_or_else(malformed)?;
    let named = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~ ".contains(&b);
    if name.is_empty() || !name.bytes().all(named) {
        return Err(malformed());
    }
    fields.push((name.to_string(), value.trim_matches(BLANK).to_string()));
    Ok(())
}
