//! HTTP/2 streams of a pooled connection (`common/httpclient` in sing-box 1.14.4), on ours-h2: a
//! response body as a byte stream, and what a request and its response are written and read with.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Uri};
use ours_h2::{Fields, Reason};

use crate::error::Error;
use crate::pool::Conn;

/// A response body read as it arrives, rather than collected as HTTP/1.1 does.
pub struct BodyStream {
    inner: ours_h2::Stream,
}

impl BodyStream {
    pub fn new(inner: ours_h2::Stream) -> BodyStream {
        BodyStream { inner }
    }
}

impl tokio::io::AsyncRead for BodyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for BodyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "a response body is read-only",
        )))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Builds the header map of a request, from the pairs the caller wrote.
pub fn headers(pairs: &[(String, String)]) -> Result<HeaderMap, Error> {
    let mut map = HeaderMap::with_capacity(pairs.len());
    for (name, value) in pairs {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|error| Error::Failed(format!("header {name}: {error}")))?;
        let value = HeaderValue::from_str(value)
            .map_err(|error| Error::Failed(format!("header {name}: {error}")))?;
        map.append(name, value);
    }
    Ok(map)
}

pub fn parse_uri(text: &str) -> Result<Uri, Error> {
    text.parse()
        .map_err(|error| Error::Failed(format!("{text}: {error}")))
}

/// Whether a header names a connection rather than a message: HTTP/2 forbids those in a request
/// (RFC 9113, section 8.2.2), so the versioned writer leaves them out, as Go's client does when
/// it speaks HTTP/2. `TE` is allowed only as `trailers`.
pub fn is_h2_header(name: &HeaderName, value: Option<&HeaderValue>) -> bool {
    let connection = name == http::header::HOST
        || name == http::header::CONNECTION
        || name == http::header::TRANSFER_ENCODING
        || name == http::header::UPGRADE
        || name.as_str().eq_ignore_ascii_case("keep-alive")
        || name.as_str().eq_ignore_ascii_case("proxy-connection");
    connection || (name == http::header::TE && value.is_none_or(|value| value != "trailers"))
}

/// Sends `body` and ends the stream; the stream queues it as the peer's windows allow. A server
/// that answered in full may reset with NO_ERROR before taking it all (RFC 9113, section 8.1),
/// which ends the upload without failing the request.
pub async fn send_body(
    conn: &Conn,
    stream: &mut ours_h2::Stream,
    body: &[u8],
) -> Result<(), Error> {
    let sent = async {
        if !body.is_empty() {
            std::future::poll_fn(|cx| stream.poll_ready_send(cx)).await?;
            stream.start_send(Bytes::copy_from_slice(body));
        }
        std::future::poll_fn(|cx| stream.poll_finish(cx)).await
    };
    match sent.await {
        Ok(()) | Err(ours_h2::Error::Stream(Reason::NO_ERROR)) => Ok(()),
        Err(error) => Err(conn.error(error)),
    }
}

/// `200 OK`, or the bare code when it has no standard reason.
pub fn status_text(status: u16) -> String {
    match http::StatusCode::from_u16(status)
        .ok()
        .and_then(|code| code.canonical_reason())
    {
        Some(reason) => format!("{status} {reason}"),
        None => status.to_string(),
    }
}

pub fn split(response: &Fields) -> (u16, String, Vec<(String, String)>) {
    let status = response.status().unwrap_or(0);
    let headers = response
        .iter()
        .filter(|(name, _)| !name.starts_with(b":"))
        .map(|(name, value)| {
            (
                String::from_utf8_lossy(name).into_owned(),
                String::from_utf8_lossy(value).into_owned(),
            )
        })
        .collect();
    (status, status_text(status), headers)
}
