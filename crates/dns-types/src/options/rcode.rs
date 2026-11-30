//! `DNSRCode`: a response code by number or by miekg name.

use ours_json::{Node, Number, Value};

use ours_codec::{Cx, Decode, Encode, Result};

/// A DNS response code: a number, or its miekg name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DNSRCode(pub i64);

/// miekg/dns `RcodeToString`.
const RCODE_NAMES: &[(i64, &str)] = &[
    (0, "NOERROR"),
    (1, "FORMERR"),
    (2, "SERVFAIL"),
    (3, "NXDOMAIN"),
    (4, "NOTIMP"),
    (5, "REFUSED"),
    (6, "YXDOMAIN"),
    (7, "YXRRSET"),
    (8, "NXRRSET"),
    (9, "NOTAUTH"),
    (10, "NOTZONE"),
    (11, "DSOTYPENI"),
    (16, "BADSIG"),
    (17, "BADKEY"),
    (18, "BADTIME"),
    (19, "BADMODE"),
    (20, "BADNAME"),
    (21, "BADALG"),
    (22, "BADTRUNC"),
    (23, "BADCOOKIE"),
];

impl DNSRCode {
    pub fn name(&self) -> Option<&'static str> {
        RCODE_NAMES
            .iter()
            .find(|(value, _)| *value == self.0)
            .map(|&(_, name)| name)
    }

    pub fn from_name(name: &str) -> Option<Self> {
        // miekg keeps the misspelt `NOTIMPL` for compatibility.
        if name == "NOTIMPL" {
            return Some(DNSRCode(4));
        }
        RCODE_NAMES
            .iter()
            .find(|(_, known)| *known == name)
            .map(|&(value, _)| DNSRCode(value))
    }
}

impl Decode for DNSRCode {
    fn decode(&mut self, node: &Node, cx: &mut Cx) -> Result<()> {
        let mut number: i64 = 0;
        if number.decode(node, cx).is_ok() {
            self.0 = number;
            return Ok(());
        }
        let mut name = String::new();
        name.decode(node, cx)?;
        *self = DNSRCode::from_name(&name)
            .ok_or_else(|| cx.error(node, format_args!("unknown rcode: {name}")))?;
        Ok(())
    }
}

impl Encode for DNSRCode {
    fn encode(&self) -> Value {
        match self.name() {
            Some(name) => Value::String(name.to_string()),
            None => Value::Number(Number::from(self.0)),
        }
    }
}

impl ours_codec::References for DNSRCode {}

#[cfg(test)]
mod tests {
    use ours_codec::decode_new;

    use super::*;

    #[test]
    fn rcodes() {
        let rcode = |text: &str| {
            decode_new::<DNSRCode>(&ours_json::parse(text.as_bytes()).unwrap(), &mut Cx::new())
        };
        assert_eq!(rcode("\"NXDOMAIN\"").unwrap(), DNSRCode(3));
        assert_eq!(
            rcode("\"NOTIMPL\"").unwrap().encode(),
            Value::String("NOTIMP".into())
        );
        assert_eq!(rcode("100").unwrap().encode(), Value::Number(100i64.into()));
        assert_eq!(
            rcode("\"nxdomain\"").unwrap_err().message,
            "unknown rcode: nxdomain"
        );
        assert!(rcode("true").is_err());
    }
}
