//! A stream that first gives back the bytes already read from it, and then is the stream under it
//! to the relay: the bytes read past a `CONNECT` head belong in front of the tunnel, and once they
//! are out the relay splices the socket or opens and seals TLS records in place.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use ours_api::Stream;
use ours_api::stream::{ReadForm, Splice, WriteForm};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Bytes read off a connection before the protocol under it was decided, put back in front of
/// it: the rest of a `CONNECT` request head, or a SOCKS greeting that came with more.
pub struct Buffered {
    prefix: Vec<u8>,
    read: usize,
    inner: Stream,
}

impl Buffered {
    pub fn new(prefix: Vec<u8>, inner: Stream) -> Buffered {
        Buffered {
            prefix,
            read: 0,
            inner,
        }
    }
}

impl AsyncRead for Buffered {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read < self.prefix.len() {
            let n = buf.remaining().min(self.prefix.len() - self.read);
            let (start, end) = (self.read, self.read + n);
            buf.put_slice(&self.prefix[start..end]);
            self.read = end;
            if self.read == self.prefix.len() {
                self.prefix = Vec::new();
                self.read = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Buffered {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Splice for Buffered {
    fn copy_buffer_size(&self) -> Option<usize> {
        self.inner.copy_buffer_size()
    }

    fn read_form(&mut self) -> ReadForm<'_> {
        if self.read < self.prefix.len() {
            return ReadForm::Copy;
        }
        self.inner.read_form()
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        let mut pending = self.prefix.split_off(self.read.min(self.prefix.len()));
        self.prefix = Vec::new();
        self.read = 0;
        // Bytes the TLS under the tunnel decrypted and did not hand over yet come after these.
        pending.extend(self.inner.take_read_pending());
        pending
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        self.inner.write_form()
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        self.inner.take_write_head()
    }

    fn put_back(&mut self, mut data: Vec<u8>) {
        // What sniffing read goes before what the head left; the socket never saw any of it.
        let rest = self.prefix.split_off(self.read.min(self.prefix.len()));
        data.extend_from_slice(&rest);
        self.prefix = data;
        self.read = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn the_prefix_comes_first() {
        let inner = Stream::Boxed(Box::new(tokio::io::duplex(64).0));
        let mut buffered = Buffered::new(b"\x16\x03\x01".to_vec(), inner);
        let mut data = [0u8; 3];
        buffered.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"\x16\x03\x01");
        // The prefix is dropped once given back.
        assert!(buffered.prefix.is_empty());
    }

    #[tokio::test]
    async fn a_drained_prefix_lets_the_tunnel_splice() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
        let accepted = accepted.unwrap().0;
        let mut tunnel = Stream::Spliced(Box::new(Buffered::new(
            b"\x16\x03\x01\x02".to_vec(),
            Stream::Tcp(accepted),
        )));
        assert!(
            tunnel.read_form().side().is_none(),
            "the socket is not the tunnel's until the prefix is out"
        );
        assert!(
            tunnel.write_form().side().is_some(),
            "nothing is written before the tunnel"
        );
        assert_eq!(tunnel.take_read_pending(), b"\x16\x03\x01\x02");
        assert!(
            tunnel.read_form().side().is_some(),
            "with the prefix drained the bytes come from the socket"
        );
        assert!(tunnel.write_form().side().is_some());
        drop(client);
    }

    #[tokio::test]
    async fn what_was_read_in_the_process_goes_first() {
        let (near, mut far) = tokio::io::duplex(64);
        let mut tunnel = Buffered::new(b"\x16\x03\x01\x02".to_vec(), Stream::Boxed(Box::new(near)));
        let mut first = [0u8; 2];
        tunnel.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"\x16\x03");
        far.write_all(b"body").await.unwrap();
        // The rest of the prefix, then the connection.
        tunnel.put_back(b"sniffed".to_vec());
        assert_eq!(tunnel.take_read_pending(), b"sniffed\x01\x02");
        let mut rest = [0u8; 4];
        tunnel.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"body");
    }
}
