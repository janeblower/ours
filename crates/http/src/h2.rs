//! The HTTP/2 side of the client (`common/httpclient` in sing-box 1.14.4), on ours-h2: a request
//! and its streamed body.

use std::collections::HashSet;

use http::{HeaderMap, HeaderName, HeaderValue, Method};
use ours_h2::Fields;

use ours_http_client::Error;
use ours_http_client::h2::{BodyStream, headers, is_h2_header, parse_uri, send_body, split};
use ours_http_client::pool::Pool;

use crate::Client;
use crate::options::{Options, Version};
use crate::{Io, RequestHead, ResponseStream};

impl Client {
    /// A request over the pooled connection, opening one if there is none; the body comes back
    /// streamed.
    pub(crate) async fn h2_request(
        &self,
        pool: &Pool,
        head: &RequestHead,
    ) -> Result<ResponseStream, Error> {
        if head.method == Method::CONNECT {
            return Err(Error::Failed("send does not take a CONNECT".to_string()));
        }
        let (conn, slot) = pool.acquire().await?;
        conn.ready().await?;
        let request = self.request_fields(head)?;
        let has_body = head.body.is_some();
        let (response, mut stream) = conn.send(&request, !has_body)?;
        if let Some(body) = &head.body {
            send_body(&conn, &mut stream, body).await?;
        }
        let response = response.await.map_err(|error| conn.error(error))?;
        let (status, status_text, headers) = split(&response);
        let body: Box<dyn Io> = Box::new(BodyStream::new(stream));
        Ok(ResponseStream::new(
            status,
            status_text,
            headers,
            body,
            Some(slot),
            self.options.max_body_size(),
        ))
    }

    /// The `:authority` a request carries: its own `Host`, else the client's, else the URL's.
    fn authority_for(&self, head: &RequestHead) -> String {
        head.host
            .clone()
            .or_else(|| self.host.clone())
            .unwrap_or_else(|| head.url.authority())
    }

    /// The headers a request carries: the client's, then the request's over them, with the
    /// connection-specific ones HTTP/2 refuses left out. A name repeated in the request replaces
    /// the client's values rather than joining them, and its own values all stay.
    fn merged_headers(&self, head: &RequestHead) -> Result<HeaderMap, Error> {
        let mut map = headers(&self.headers)?;
        let mut replaced = HashSet::new();
        for (name, value) in &head.headers {
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|error| Error::Failed(format!("header {name}: {error}")))?;
            let value = HeaderValue::from_str(value)
                .map_err(|error| Error::Failed(format!("header {name}: {error}")))?;
            if replaced.insert(name.clone()) {
                map.remove(&name);
            }
            map.append(name, value);
        }
        Ok(map)
    }

    /// Appends the request's headers after its pseudo-header fields. `Host` is carried by
    /// `:authority` in HTTP/2.
    fn push_headers(&self, head: &RequestHead, fields: &mut Fields) -> Result<(), Error> {
        for (name, value) in self
            .merged_headers(head)?
            .iter()
            .filter(|(name, value)| !is_h2_header(name, Some(value)))
        {
            fields.push(name.as_str().as_bytes(), value.as_bytes());
        }
        Ok(())
    }

    /// The header list of a request.
    fn request_fields(&self, head: &RequestHead) -> Result<Fields, Error> {
        let scheme = if head.url.https { "https" } else { "http" };
        let uri = parse_uri(&format!(
            "{scheme}://{}{}",
            self.authority_for(head),
            head.url.target
        ))?;
        let mut fields = Fields::new();
        fields.push(b":method", head.method.as_str().as_bytes());
        fields.push(b":scheme", scheme.as_bytes());
        fields.push(
            b":authority",
            uri.authority()
                .map_or("", |authority| authority.as_str())
                .as_bytes(),
        );
        fields.push(
            b":path",
            uri.path_and_query()
                .map_or("/", |path| path.as_str())
                .as_bytes(),
        );
        self.push_headers(head, &mut fields)?;
        // As the HTTP/1.1 writer and Go's client do: some servers, Cloudflare's DoH among them,
        // refuse a POST without it.
        if let Some(body) = &head.body
            && fields.get("content-length").is_none()
        {
            fields.push(b"content-length", body.len().to_string().as_bytes());
        }
        Ok(fields)
    }
}

/// The ALPN a version offers: `h2` alone when the version is fixed, beside `http/1.1` when it may
/// fall back. HTTP/3 offers `h3`, which is not spoken yet: the client refuses it before a
/// connection is dialled, so the offer is only here for the contract.
pub(crate) fn alpn(options: &Options) -> Vec<Vec<u8>> {
    match options.version {
        Version::Http1 => vec![b"http/1.1".to_vec()],
        Version::Http2 => {
            let mut protocols = vec![b"h2".to_vec()];
            if !options.disable_version_fallback {
                protocols.push(b"http/1.1".to_vec());
            }
            protocols
        }
        Version::Http3 => vec![b"h3".to_vec()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_come_from_the_request_pairs() {
        let map = headers(&[
            ("accept".to_string(), "a".to_string()),
            ("accept".to_string(), "b".to_string()),
        ])
        .unwrap();
        let values: Vec<_> = map
            .get_all("accept")
            .iter()
            .map(|value| value.to_str().unwrap().to_string())
            .collect();
        assert_eq!(values, ["a", "b"]);
        assert!(headers(&[("bad name".to_string(), "x".to_string())]).is_err());
        assert!(headers(&[("x".to_string(), "bad\nvalue".to_string())]).is_err());
    }

    #[test]
    fn alpn_follows_the_version_and_its_fallback() {
        let mut options = Options::default();
        assert_eq!(alpn(&options), vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        options.disable_version_fallback = true;
        assert_eq!(alpn(&options), vec![b"h2".to_vec()]);
        options.version = Version::Http1;
        assert_eq!(alpn(&options), vec![b"http/1.1".to_vec()]);
        options.version = Version::Http3;
        assert_eq!(alpn(&options), vec![b"h3".to_vec()]);
    }

    #[test]
    fn connection_headers_stay_off_the_request() {
        for name in [
            "Host",
            "Connection",
            "Transfer-Encoding",
            "Upgrade",
            "Keep-Alive",
            "Proxy-Connection",
        ] {
            assert!(
                is_h2_header(&HeaderName::from_bytes(name.as_bytes()).unwrap(), None),
                "{name}"
            );
        }
        let te = HeaderName::from_bytes(b"te").unwrap();
        // Plain `TE: trailers` is the one connection header HTTP/2 allows.
        assert!(!is_h2_header(
            &te,
            Some(&HeaderValue::from_static("trailers"))
        ));
        assert!(is_h2_header(&te, Some(&HeaderValue::from_static("gzip"))));
        assert!(!is_h2_header(
            &HeaderName::from_bytes(b"authorization").unwrap(),
            None
        ));
    }

    /// A name the request repeats keeps all of its values, and a name the request sets replaces
    /// the client's rather than adding to them.
    #[test]
    fn request_headers_keep_their_repeated_values() {
        let mut options = Options::default();
        options.headers.insert(
            "X-Dup".to_string(),
            ours_codec::types::Listable(vec!["client".to_string()]),
        );
        options.headers.insert(
            "X-Only".to_string(),
            ours_codec::types::Listable(vec!["kept".to_string()]),
        );
        let client = Client::new_for_tests(options);
        let mut head = RequestHead::new(
            Method::GET,
            crate::Url::parse("https://example.com/").unwrap(),
        );
        head.headers = vec![
            ("X-Dup".to_string(), "a".to_string()),
            ("X-Dup".to_string(), "b".to_string()),
        ];
        let map = client.merged_headers(&head).unwrap();
        let values: Vec<_> = map
            .get_all("x-dup")
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(values, ["a", "b"]);
        assert_eq!(map.get("x-only").unwrap(), "kept");
    }
}
