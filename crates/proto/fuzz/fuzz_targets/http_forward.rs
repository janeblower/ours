//! The HTTP forward proxy's parsing of hostile bytes: a request head and what is derived from it,
//! a response head, the plain `http1` helpers, and the chunked relay, which must copy the same
//! body however the peer's stream is cut into reads and never produce more than it was given.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ours_proto::http::forward::{self, Framing};
use ours_proto::http::head::{self, Read};
use ours_proto::http1;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, BufReader, ReadBuf};

struct Cut<'a> {
    data: &'a [u8],
    sizes: &'a [u8],
    at: usize,
}

impl AsyncRead for Cut<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let size = match self.sizes.split_first() {
            Some((&n, rest)) => {
                self.sizes = rest;
                usize::from(n).max(1)
            }
            None => usize::MAX,
        };
        let take = size.min(buf.remaining()).min(self.data.len() - self.at);
        let at = self.at;
        buf.put_slice(&self.data[at..at + take]);
        self.at += take;
        Poll::Ready(Ok(()))
    }
}

fn reader<'a>(data: &'a [u8], sizes: &'a [u8]) -> BufReader<Cut<'a>> {
    BufReader::new(Cut {
        data,
        sizes,
        at: 0,
    })
}

async fn relay(data: &[u8], sizes: &[u8], framing: Framing) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let result = forward::copy_body(&mut reader(data, sizes), &mut out, framing).await;
    (out, result.is_ok())
}

async fn chunked(data: &[u8], sizes: &[u8]) {
    for framing in [Framing::Chunked, Framing::ChunkedDecoded] {
        let whole = relay(data, &[], framing).await;
        let cut = relay(data, sizes, framing).await;
        assert_eq!(whole.1, cut.1, "{framing:?} depends on how reads are cut");
        assert!(whole.0.len() <= data.len());
        // Framing is passed on as it is read, so how much precedes an error depends on the cut.
        if whole.1 || framing == Framing::ChunkedDecoded {
            assert_eq!(whole.0, cut.0, "{framing:?} depends on how reads are cut");
        }
        if framing == Framing::Chunked {
            assert!(data.starts_with(&whole.0) && data.starts_with(&cut.0));
        }
    }
}

async fn response(data: &[u8], sizes: &[u8]) {
    let mut reader = reader(data, sizes);
    let Ok(Some(head)) = forward::read_head(&mut reader).await else {
        return;
    };
    let Read::Done { request, .. } = head::parse(b"GET http://a/ HTTP/1.1\r\nHost: a\r\n\r\n", 0)
    else {
        unreachable!()
    };
    if let Ok(plan) = forward::plan_response(&request, &head, true) {
        forward::response_head(&request, &head, &plan, true);
        let mut rest = Vec::new();
        let _ = forward::copy_body(&mut reader, &mut rest, plan.body).await;
    }
    forward::interim_head(&request, &head);
    forward::upgrade_head(&request, &head);
}

fn request(data: &[u8]) {
    let Read::Done { request, .. } = head::parse(data, 0) else {
        return;
    };
    let framing = forward::request_framing(&request);
    forward::request_head(&request, framing.unwrap_or(Framing::None), None);
    forward::request_head(&request, Framing::Chunked, Some(b"websocket"));
    forward::target_authority(&request.target);
    forward::origin_form(&request.target);
}

fn plain(data: &[u8]) {
    if let Ok(head) = http1::parse_head(data) {
        let _ = http1::screen(&head);
        let _ = head.request();
        head.status();
    }
    let text = String::from_utf8_lossy(data);
    http1::request_line(&text);
    let _ = http1::target(&text);
    let _ = http1::path(&text);
    http1::canonical(&text);
    // Only what starts with a slash is a path of its own, not an authority or an opaque target.
    let path = format!("/{text}");
    assert_eq!(http1::path(&http1::escape_path(&path)).unwrap(), path);
}

fuzz_target!(|data: &[u8]| {
    let Some((&which, data)) = data.split_first() else {
        return;
    };
    // The bytes after the selector first cut the stream, then are the stream.
    let (sizes, body) = data.split_at(data.len().min(usize::from(which >> 2)));
    let run = |future: Pin<Box<dyn Future<Output = ()> + '_>>| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    };
    match which % 4 {
        0 => request(data),
        1 => run(Box::pin(response(body, sizes))),
        2 => run(Box::pin(chunked(body, sizes))),
        _ => plain(data),
    }
});
