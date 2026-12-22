//! The single mux.cool session v2ray-plugin carries its connection in (sing-vmess
//! `MuxConnWrapper`), framed as Xray `common/mux` frames it.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use ours_api::Destination;
use ours_wire::cool::{
    self, NETWORK_TCP, OPTION_DATA, OPTION_ERROR, STATUS_END, STATUS_KEEP, STATUS_KEEP_ALIVE,
    STATUS_NEW,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The destination the session is opened to, as a mux.cool client asks its outbound for it.
pub(super) const DESTINATION: &str = cool::DESTINATION;

/// Data a frame carries at most; Xray writes buffers of 8 KiB, any length up to 64 KiB reads.
const MAX_DATA: usize = 16 * 1024;

/// A frame's header, as its sender writes it: `open` names the network and address of a new
/// session.
fn frame_header(
    out: &mut Vec<u8>,
    session: u16,
    status: u8,
    option: u8,
    open: Option<(u8, &Destination)>,
) -> io::Result<()> {
    let open = open.map(|(network, destination)| (network, destination.address()));
    cool::put_header(
        out,
        session,
        status,
        option,
        open.as_ref().map(|(network, address)| (*network, address)),
    )
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mux: domain too long"))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

/// One TCP session, the connection's only one (sing-vmess `MuxConnWrapper`): what v2ray-plugin
/// puts on its WebSocket. The session opens with the first write.
pub(super) struct Single<S> {
    inner: S,
    destination: Destination,
    opened: bool,
    out: Vec<u8>,
    out_at: usize,
    /// Bytes the caller handed over that the frame in `out` carries.
    taken: usize,
    input: Vec<u8>,
    /// Data of the current frame not yet read.
    remaining: usize,
    eof: bool,
}

impl<S> Single<S> {
    pub(super) fn new(inner: S, destination: Destination) -> Single<S> {
        Single {
            inner,
            destination,
            opened: false,
            out: Vec::new(),
            out_at: 0,
            taken: 0,
            input: Vec::new(),
            remaining: 0,
            eof: false,
        }
    }
}

impl<S: AsyncRead + Unpin> Single<S> {
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut chunk = [0u8; 4096];
        let mut read = ReadBuf::new(&mut chunk);
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut read))?;
        if read.filled().is_empty() {
            return Poll::Ready(Ok(false));
        }
        self.input.extend_from_slice(read.filled());
        Poll::Ready(Ok(true))
    }

    /// Takes in frame headers until data is next; false at the end of the session.
    fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        loop {
            if self.remaining > 0 {
                return Poll::Ready(Ok(true));
            }
            if self.eof {
                return Poll::Ready(Ok(false));
            }
            if let Some(header) = self.header()? {
                let (used, data) = header;
                self.input.drain(..used);
                match data {
                    Some(size) => self.remaining = size,
                    None => continue,
                }
                continue;
            }
            if !ready!(self.poll_fill(cx))? {
                return Poll::Ready(if self.input.is_empty() {
                    Ok(false)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
        }
    }

    /// The next frame's header in the input: how long it is, and how much data follows it.
    fn header(&mut self) -> io::Result<Option<(usize, Option<usize>)>> {
        let Some(head) = self.input.get(..2) else {
            return Ok(None);
        };
        let length = usize::from(u16::from_be_bytes([head[0], head[1]]));
        if length < 4 {
            return Err(invalid(&format!("mux: invalid frame length {length}")));
        }
        let Some(meta) = self.input.get(2..2 + length) else {
            return Ok(None);
        };
        let (status, option) = (meta[2], meta[3]);
        match status {
            STATUS_NEW => return Err(invalid("unexpected frame new")),
            STATUS_KEEP | STATUS_KEEP_ALIVE => {}
            STATUS_END => {
                self.eof = true;
                return Ok(Some((2 + length, None)));
            }
            status => return Err(invalid(&format!("unexpected frame: {status}"))),
        }
        if option & OPTION_ERROR != 0 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "remote closed",
            ));
        }
        if option & OPTION_DATA == 0 {
            return Ok(Some((2 + length, None)));
        }
        let Some(size) = self.input.get(2 + length..4 + length) else {
            return Ok(None);
        };
        Ok(Some((
            4 + length,
            Some(usize::from(u16::from_be_bytes([size[0], size[1]]))),
        )))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Single<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !ready!(this.poll_frame(cx))? {
            return Poll::Ready(Ok(()));
        }
        if this.input.is_empty() {
            let limit = this.remaining.min(buf.remaining());
            let mut limited = ReadBuf::new(buf.initialize_unfilled_to(limit));
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut limited))?;
            let read = limited.filled().len();
            if read == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            buf.advance(read);
            this.remaining -= read;
            return Poll::Ready(Ok(()));
        }
        let take = this.remaining.min(buf.remaining()).min(this.input.len());
        buf.put_slice(&this.input[..take]);
        this.input.drain(..take);
        this.remaining -= take;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> Single<S> {
    fn poll_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_at < self.out.len() {
            let written =
                ready!(Pin::new(&mut self.inner).poll_write(cx, &self.out[self.out_at..]))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_at += written;
        }
        self.out.clear();
        self.out_at = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Single<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.out.is_empty() {
            let data = &buf[..buf.len().min(MAX_DATA)];
            if this.opened {
                frame_header(&mut this.out, 0, STATUS_KEEP, OPTION_DATA, None)?;
            } else {
                frame_header(
                    &mut this.out,
                    0,
                    STATUS_NEW,
                    OPTION_DATA,
                    Some((NETWORK_TCP, &this.destination)),
                )?;
                this.opened = true;
            }
            this.out
                .extend_from_slice(&(data.len() as u16).to_be_bytes());
            this.out.extend_from_slice(data);
            this.taken = data.len();
        }
        ready!(this.poll_out(cx))?;
        Poll::Ready(Ok(std::mem::take(&mut this.taken)))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_out(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_out(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_single_session_carries_a_stream() {
        let (client, mut server) = tokio::io::duplex(64);
        let destination = Destination::Socket("127.0.0.1:80".parse().unwrap());
        let mut client = Single::new(client, destination.clone());
        let writer = ours_api::task::spawn(async move {
            client.write_all(b"hello").await.unwrap();
            client.write_all(b" world").await.unwrap();
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            answer
        });
        let mut wire = Vec::new();
        loop {
            let mut chunk = [0u8; 64];
            let read = server.read(&mut chunk).await.unwrap();
            wire.extend_from_slice(&chunk[..read]);
            if let Some(first) = cool::Frame::parse(&wire).unwrap()
                && cool::Frame::parse(&wire[first.len..]).unwrap().is_some()
            {
                break;
            }
        }
        let first = cool::Frame::parse(&wire).unwrap().unwrap();
        assert_eq!(
            (first.status, &wire[first.data.clone().unwrap()]),
            (STATUS_NEW, &b"hello"[..])
        );
        let second = cool::Frame::parse(&wire[first.len..]).unwrap().unwrap();
        assert_eq!(
            (second.status, &wire[first.len..][second.data.unwrap()]),
            (STATUS_KEEP, &b" world"[..])
        );
        let mut reply = Vec::new();
        frame_header(&mut reply, 0, STATUS_KEEP_ALIVE, 0, None).unwrap();
        frame_header(&mut reply, 0, STATUS_KEEP, OPTION_DATA, None).unwrap();
        reply.extend_from_slice(&[0, 2, b'o', b'k']);
        frame_header(&mut reply, 0, STATUS_END, 0, None).unwrap();
        server.write_all(&reply).await.unwrap();
        assert_eq!(writer.await.unwrap(), b"ok");
    }
}
