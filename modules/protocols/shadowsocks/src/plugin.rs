//! SIP003 plugins as sing-box builds them in (`transport/sip003`): `obfs-local` (simple-obfs) and
//! `v2ray-plugin`. Each opens the TCP connection to the server in place of the dialer; UDP goes
//! to the server as it would without a plugin.

#[cfg(feature = "v2ray-plugin")]
mod cool;
mod obfs;
#[cfg(feature = "v2ray-plugin")]
mod v2ray;

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use ours_api::dial::Dialer;
use ours_api::{BoxFuture, Context, Destination, Metadata, Stream};

/// A plugin, built once for its outbound.
pub(crate) trait Plugin: Send + Sync {
    /// Opens a connection to the server through the plugin; `metadata` is the dial to the server.
    fn connect<'a>(
        &'a self,
        dialer: &'a dyn Dialer,
        metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Stream>>;
}

/// Builds the plugin `name` with `options`, the SIP003 `plugin_opts` string.
pub(crate) fn build(
    name: &str,
    options: &str,
    server: &Destination,
    cx: &Context<'_>,
) -> Result<Arc<dyn Plugin>, String> {
    let options = Args::parse(options).map_err(|error| format!("parse plugin_opts: {error}"))?;
    match name {
        "obfs-local" => Ok(Arc::new(obfs::Obfs::new(
            &options,
            server,
            ours_config::options::clock(cx.services),
        )?)),
        #[cfg(feature = "v2ray-plugin")]
        "v2ray-plugin" => Ok(Arc::new(v2ray::V2Ray::new(&options, server, cx)?)),
        _ => Err(format!("plugin not found: {name}")),
    }
}

/// `SS_PLUGIN_OPTIONS`: `k=v` pairs after semicolons, a key without `=` standing for `k=1`, and
/// `\` escaping the next byte (sing-box `sip003/args.go`).
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Args(HashMap<String, Vec<String>>);

impl Args {
    pub(crate) fn parse(text: &str) -> Result<Args, String> {
        let mut args = Args::default();
        let bytes = text.as_bytes();
        let mut at = 0;
        while at < bytes.len() {
            let (key, used) = unescape(&text[at..], b"=;")?;
            if key.is_empty() {
                return Err(format!("empty key in {:?}", &text[at..]));
            }
            at += used;
            if at >= bytes.len() || bytes[at] != b'=' {
                args.0.entry(key).or_default().push("1".to_string());
                at += 1;
                continue;
            }
            at += 1;
            let (value, used) = unescape(&text[at..], b";")?;
            at += used + 1;
            args.0.entry(key).or_default().push(value);
        }
        Ok(args)
    }

    /// The first value of `key`.
    pub(crate) fn get(&self, key: &str) -> Option<&str> {
        self.0
            .get(key)
            .and_then(|values| values.first())
            .map(String::as_str)
    }
}

/// Reads up to the first unescaped byte of `stop`; gives the text and how far it read.
fn unescape(text: &str, stop: &[u8]) -> Result<(String, usize), String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() && !stop.contains(&bytes[at]) {
        if bytes[at] == b'\\' {
            at += 1;
            if at >= bytes.len() {
                return Err(format!("nothing following final escape in {text:?}"));
            }
        }
        out.push(bytes[at]);
        at += 1;
    }
    Ok((
        String::from_utf8(out).map_err(|_| "plugin_opts is not UTF-8".to_string())?,
        at,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_parse_as_sip003_says() {
        let args = Args::parse(r"obfs=tls;obfs-host=a\;b\=c;tls;mux=0;obfs=http").unwrap();
        assert_eq!(args.get("obfs"), Some("tls"));
        assert_eq!(args.get("obfs-host"), Some("a;b=c"));
        assert_eq!(args.get("tls"), Some("1"));
        assert_eq!(args.get("mux"), Some("0"));
        assert_eq!(args.get("path"), None);
        assert_eq!(Args::parse("").unwrap(), Args::default());
        assert!(Args::parse("=x").is_err());
        assert!(Args::parse(r"a=b\").is_err());
    }
}
