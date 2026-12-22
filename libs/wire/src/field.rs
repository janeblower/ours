//! The field lines of an HTTP/1 response head as Go's `net/textproto` reads them.

fn trim(mut value: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] | [rest @ .., b' ' | b'\t'] = value {
        value = rest;
    }
    value
}

/// Adds `line`, without its line end, to `fields`. A name keeps the spaces before its colon, so
/// `Content-Length : 5` frames nothing; a line that starts with a blank continues the last value
/// after a space, even when nothing else is on it.
/// A value is bytes, in no particular encoding, without control characters.
pub fn push(fields: &mut Vec<(String, Vec<u8>)>, line: &[u8]) -> Result<(), String> {
    let malformed = || format!("malformed MIME header line: {}", line.escape_ascii());
    if line.iter().any(|b| b.is_ascii_control() && *b != b'\t') {
        return Err(malformed());
    }
    if line.starts_with(b" ") || line.starts_with(b"\t") {
        let (_, value) = fields.last_mut().ok_or_else(malformed)?;
        if !value.is_empty() {
            value.push(b' ');
        }
        value.extend_from_slice(trim(line));
        return Ok(());
    }
    let colon = line.iter().position(|&b| b == b':').ok_or_else(malformed)?;
    let (name, value) = (&line[..colon], &line[colon + 1..]);
    let named = |b: &u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~ ".contains(b);
    if name.is_empty() || !name.iter().all(named) {
        return Err(malformed());
    }
    fields.push((
        String::from_utf8_lossy(name).into_owned(),
        trim(value).to_vec(),
    ));
    Ok(())
}
