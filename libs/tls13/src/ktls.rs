//! Kernel TLS (`kernel_tx`, `kernel_rx`): once the handshake is done, the kernel encrypts what
//! is sent and decrypts what is received, so data can move between sockets by splice without
//! entering the process. Only TLS 1.3, as in sing-box.
//!
//! Unstable: built only with the `unstable-ktls` feature; TLS in the process is the supported
//! path.
//!
//! Before the kernel takes over receiving, every record already read is decrypted here, and a
//! record only partly read is read to its end: the kernel must start at a record boundary. A
//! connection rustls set up is read through [`Boundary`] during its handshake, so rustls never
//! holds part of a record when it hands its keys over.
//!
//! A KeyUpdate either side starts needs the kernel to take new keys, which only Linux 6.14
//! does; on an older kernel the connection fails with an error saying so rather than carrying
//! on under keys the peer has left behind. The traffic secrets come from rustls's `KeyLog`: the
//! keys are read off the connection and the secrets are checked against them.

use crate::lock;
use std::io;
#[cfg(feature = "unstable-ktls")]
use std::os::fd::AsFd;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, ready};

use rustls::ConnectionTrafficSecrets;
#[cfg(feature = "unstable-ktls")]
use tokio::io::Interest;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tracing::debug;

#[cfg(feature = "unstable-ktls")]
use crate::{Kernel, KernelOps};
use crate::{Keys, Suite, TlsStream};

const HEADER: usize = 5;

#[cfg(feature = "unstable-ktls")]
fn ops() -> KernelOps<TcpStream> {
    KernelOps {
        recv,
        send,
        install,
    }
}

fn kernel_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("initialize kernel TLS: {error}"))
}

/// Hands the connection's directions to the kernel as asked.
pub async fn into_kernel(
    mut stream: TlsStream<TcpStream>,
    tx: bool,
    rx: bool,
) -> io::Result<TlsStream<TcpStream>> {
    std::future::poll_fn(|cx| stream.poll_kernel(cx, tx, rx)).await?;
    Ok(stream)
}

#[cfg(feature = "unstable-ktls")]
impl TlsStream<TcpStream> {
    /// Hands the directions asked for to the kernel, on top of any it has already: sending once
    /// what was sealed here is out, receiving at the next record boundary, every record read
    /// before it decrypted here. Either can come at any point of the connection.
    pub fn poll_kernel(
        &mut self,
        cx: &mut Context<'_>,
        tx: bool,
        rx: bool,
    ) -> Poll<io::Result<()>> {
        let (has_tx, has_rx) = self.kernel();
        let (tx, rx) = (tx && !has_tx, rx && !has_rx);
        if !tx && !rx {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_send(cx))?;
        if rx {
            // What the process decrypted and nobody read yet goes first, before what the
            // kernel will decrypt.
            self.put_back(Vec::new());
            loop {
                self.drain_records()?;
                let (tcp, incoming, ..) = self.parts_for_kernel();
                if incoming.is_empty() {
                    break;
                }
                let missing = incoming.missing();
                let spare = incoming.spare();
                ready!(tcp.poll_read_ready(cx))?;
                match tcp.try_read(&mut spare[..missing]) {
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                    Ok(read) => incoming.filled(read),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => return Poll::Ready(Err(error)),
                }
            }
        }
        if tx && self.peer_limit() {
            return Poll::Ready(Err(kernel_error(
                "the peer limits record sizes, which kernel TLS does not",
            )));
        }
        let (tcp, _, read, write, _) = self.parts_for_kernel();
        if !has_tx && !has_rx {
            match ours_ktls_sys::attach(tcp.as_fd()) {
                // The kernel takes only an established connection: once the peer has ended
                // its side, the connection stays with the process.
                Err(error) if error.kind() == io::ErrorKind::NotConnected => {
                    return Poll::Ready(Ok(()));
                }
                attached => attached.map_err(kernel_error)?,
            }
        }
        if tx {
            install(tcp, true, write).map_err(kernel_error)?;
            write.release_cipher();
        }
        if rx {
            install(tcp, false, read).map_err(kernel_error)?;
            read.release_cipher();
        }
        match self.kernel_mut() {
            Some(kernel) => {
                kernel.tx |= tx;
                kernel.rx |= rx;
            }
            None => {
                self.set_kernel(Kernel {
                    tx,
                    rx,
                    ops: ops(),
                    key_update_due: false,
                });
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(feature = "unstable-ktls")]
fn install(tcp: &TcpStream, tx: bool, keys: &Keys) -> io::Result<()> {
    let cipher = match keys.suite.id {
        0x1301 => ours_ktls_sys::Cipher::Aes128Gcm,
        0x1302 => ours_ktls_sys::Cipher::Aes256Gcm,
        0x1303 => ours_ktls_sys::Cipher::Chacha20Poly1305,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported cipher suite",
            ));
        }
    };
    ours_ktls_sys::set_keys(
        tcp.as_fd(),
        tx,
        cipher,
        &keys.raw_key(),
        &keys.iv,
        keys.sequence,
    )
}

#[cfg(feature = "unstable-ktls")]
fn recv(tcp: &TcpStream, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<(u8, usize)>> {
    loop {
        ready!(tcp.poll_read_ready(cx))?;
        match tcp.try_io(Interest::READABLE, || {
            ours_ktls_sys::recv_record(tcp.as_fd(), buf)
        }) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            result => return Poll::Ready(result),
        }
    }
}

#[cfg(feature = "unstable-ktls")]
fn send(tcp: &TcpStream, cx: &mut Context<'_>, kind: u8, data: &[u8]) -> Poll<io::Result<()>> {
    loop {
        ready!(tcp.poll_write_ready(cx))?;
        match tcp.try_io(Interest::WRITABLE, || {
            ours_ktls_sys::send_record(tcp.as_fd(), kind, data)
        }) {
            Ok(sent) if sent == data.len() => return Poll::Ready(Ok(())),
            Ok(_) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Poll::Ready(Err(error)),
        }
    }
}

/// Reads no further than the end of the record being read, so whoever reads through it holds
/// only whole records once it stops.
#[doc(hidden)]
pub struct Boundary<S> {
    pub io: S,
    header: [u8; HEADER],
    have: usize,
    remaining: usize,
    fragment: Option<Box<crate::fragment::Writer>>,
    /// The bytes of the record being read, when kept for a handover.
    record: Option<Vec<u8>>,
}

impl<S> Boundary<S> {
    pub fn fragmented(io: S, options: crate::fragment::Options) -> Self {
        let mut stream = Self::new(io);
        stream.fragment = options
            .enabled()
            .then(|| Box::new(crate::fragment::Writer::new(options)));
        stream
    }
    pub fn new(io: S) -> Boundary<S> {
        Boundary {
            io,
            header: [0; HEADER],
            have: 0,
            remaining: 0,
            fragment: None,
            record: None,
        }
    }

    /// Keeps the bytes of the record being read until [`Boundary::unfinished`]: the reader that
    /// finishes a handshake goes on reading while bytes are there, and may take the start of a
    /// record it does not get to decrypt.
    pub fn keeping(mut self) -> Self {
        self.record = Some(Vec::new());
        self
    }

    /// Stops keeping record bytes, for a connection that stays with the reader.
    pub fn stop_keeping(&mut self) {
        self.record = None;
    }

    /// The part of a record the reader took without its end, which the stream that takes over
    /// reads first; empty at a record boundary.
    pub fn unfinished(&mut self) -> Vec<u8> {
        let record = self.record.take().unwrap_or_default();
        if self.have > 0 || self.remaining > 0 {
            record
        } else {
            Vec::new()
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Boundary<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let limit = if this.remaining == 0 {
            HEADER - this.have
        } else {
            this.remaining
        }
        .min(buf.remaining());
        let mut limited = ReadBuf::new(&mut buf.initialize_unfilled()[..limit]);
        ready!(Pin::new(&mut this.io).poll_read(cx, &mut limited))?;
        let read = limited.filled().len();
        if let Some(record) = &mut this.record {
            if this.have == 0 && this.remaining == 0 {
                record.clear();
            }
            record.extend_from_slice(limited.filled());
        }
        if this.remaining == 0 {
            this.header[this.have..this.have + read].copy_from_slice(limited.filled());
            this.have += read;
            if this.have == HEADER {
                this.remaining = usize::from(u16::from_be_bytes([this.header[3], this.header[4]]));
                this.have = 0;
            }
        } else {
            this.remaining -= read;
        }
        buf.advance(read);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Boundary<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(fragment) = &mut this.fragment {
            let result = fragment.poll_write(&mut this.io, cx, buf);
            if fragment.complete() {
                this.fragment = None;
            }
            return result;
        }
        Pin::new(&mut this.io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(fragment) = &mut this.fragment {
            ready!(fragment.poll_drain(&mut this.io, cx))?;
            this.fragment = None;
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut this = self;
        ready!(this.as_mut().poll_flush(cx))?;
        Pin::new(&mut this.get_mut().io).poll_shutdown(cx)
    }
}

/// What rustls hands over: the plaintext it read and its keys.
struct Handover {
    plaintext: Vec<u8>,
    read: Keys,
    write: Keys,
    alpn: Option<Vec<u8>>,
}

/// The `CLIENT_TRAFFIC_SECRET_0` and `SERVER_TRAFFIC_SECRET_0` secrets rustls logs, for the
/// connections that are handed to the kernel. A secret is only ever used for the direction
/// whose keys it derives, so the log needs no other association.
#[derive(Debug, Default)]
pub struct Secrets(
    Mutex<std::collections::VecDeque<(std::time::Instant, zeroize::Zeroizing<Vec<u8>>)>>,
);

/// How long a logged secret waits for its connection. Most never get one: every handshake
/// abandoned after the server's Finished, and every connection that stays in rustls, logs its
/// secrets too.
const SECRET_AGE: std::time::Duration = std::time::Duration::from_secs(120);

/// How many logged secrets wait at most, oldest dropped first: a connection's own secret is lost
/// only if half as many handshakes end within its round trip, about 1.5 MiB when full.
const MAX_SECRETS: usize = 16384;

impl Secrets {
    /// The secret, among those logged, that `keys` were made from, if any.
    fn matching(&self, keys: &Keys) -> Option<Vec<u8>> {
        let mut logged = lock(&self.0);
        // From the newest: a connection takes its secrets right after its handshake.
        let index = logged
            .iter()
            .rposition(|(_, secret)| keys.derives(secret))?;
        logged
            .remove(index)
            .map(|(_, mut secret)| std::mem::take(&mut *secret))
    }

    /// Logs `secret` at `now`, forgetting those past [`SECRET_AGE`]; [`MAX_SECRETS`] bounds what
    /// a busy server keeps within that age.
    fn keep(&self, now: std::time::Instant, secret: &[u8]) {
        let mut logged = lock(&self.0);
        while logged
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) > SECRET_AGE)
        {
            logged.pop_front();
        }
        if logged.len() >= MAX_SECRETS {
            logged.pop_front();
        }
        logged.push_back((now, secret.to_vec().into()));
    }

    /// How many logged secrets wait for their connection.
    pub fn waiting(&self) -> usize {
        lock(&self.0).len()
    }

    /// The keys of a connection, with the secret a KeyUpdate moves on from. A secret that was
    /// not kept leaves the keys without one: a KeyUpdate then fails with an error saying so,
    /// rather than the connection being refused before it starts.
    fn secure(&self, mut keys: Keys) -> Keys {
        if let Some(secret) = self.matching(&keys) {
            keys.set_secret(secret);
        }
        keys
    }
}

impl rustls::KeyLog for Secrets {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        if !self.will_log(label) {
            return;
        }
        // kTLS keeps these for the life of the connection; rustls zeroizes its own copies.
        static LOGGED: std::sync::Once = std::sync::Once::new();
        LOGGED.call_once(|| {
            debug!("tls: traffic secrets are kept in memory for kernel TLS, which rustls cannot zeroize");
        });
        self.keep(std::time::Instant::now(), secret);
    }

    fn will_log(&self, label: &str) -> bool {
        matches!(label, "CLIENT_TRAFFIC_SECRET_0" | "SERVER_TRAFFIC_SECRET_0")
    }
}

fn keys(suite: Suite, (sequence, secrets): (u64, ConnectionTrafficSecrets)) -> io::Result<Keys> {
    let (key, iv) = match secrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv }
        | ConnectionTrafficSecrets::Aes256Gcm { key, iv } => (key, iv),
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => (key, iv),
        _ => return Err(kernel_error("unsupported cipher suite")),
    };
    let iv: [u8; 12] = iv
        .as_ref()
        .try_into()
        .map_err(|_| kernel_error("unexpected IV"))?;
    Ok(Keys::from_key(suite, key.as_ref().to_vec(), iv, sequence))
}

macro_rules! handover {
    ($connection:expr, $secrets:expr) => {{
        let mut connection = $connection;
        if connection.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
            return Err(kernel_error("kernel TLS needs TLS 1.3"));
        }
        let suite = connection
            .negotiated_cipher_suite()
            .and_then(|suite| Suite::by_id(u16::from(suite.suite())))
            .ok_or_else(|| kernel_error("unsupported cipher suite"))?;
        let alpn = connection.alpn_protocol().map(<[u8]>::to_vec);
        let mut plaintext = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match io::Read::read(&mut connection.reader(), &mut buf) {
                Ok(0) => break,
                Ok(read) => plaintext.extend_from_slice(&buf[..read]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        // `dangerous_into_kernel_connection` exists only for unbuffered connections; tickets
        // and key updates are handled here instead.
        #[allow(
            deprecated,
            reason = "rustls has no replacement for buffered connections"
        )]
        let secrets = connection
            .dangerous_extract_secrets()
            .map_err(kernel_error)?;
        Handover {
            plaintext,
            read: $secrets.secure(keys(suite, secrets.rx)?),
            write: $secrets.secure(keys(suite, secrets.tx)?),
            alpn,
        }
    }};
}

/// A TLS 1.3 connection rustls set up, carried on by this crate's own stream; `secrets` are what
/// the configuration's key log collects.
pub async fn client_own(
    mut stream: tokio_rustls::client::TlsStream<Boundary<TcpStream>>,
    secrets: &Secrets,
) -> io::Result<TlsStream<TcpStream>> {
    stream.flush().await?;
    let (mut io, connection) = stream.into_inner();
    let unfinished = io.unfinished();
    let handover = handover!(connection, secrets);
    Ok(TlsStream::from_rustls(
        io.io,
        handover.read,
        handover.write,
        handover.alpn,
        handover.plaintext,
        unfinished,
    ))
}

/// As `client_own`; also gives the name the client asked for.
pub async fn server_own(
    mut stream: tokio_rustls::server::TlsStream<Boundary<TcpStream>>,
    secrets: &Secrets,
) -> io::Result<(TlsStream<TcpStream>, String)> {
    stream.flush().await?;
    let (mut io, connection) = stream.into_inner();
    let unfinished = io.unfinished();
    let server_name = connection.server_name().unwrap_or_default().to_string();
    let handover = handover!(connection, secrets);
    Ok((
        TlsStream::from_rustls(
            io.io,
            handover.read,
            handover.write,
            handover.alpn,
            handover.plaintext,
            unfinished,
        ),
        server_name,
    ))
}

/// `stream` as the TCP connection kernel TLS needs; an error for any other stream.
pub fn as_tcp<S: 'static + Send>(stream: S) -> io::Result<TcpStream> {
    let boxed: Box<dyn std::any::Any + Send> = Box::new(stream);
    boxed.downcast::<TcpStream>().map(|tcp| *tcp).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "initialize kernel TLS: needs a plain TCP connection",
        )
    })
}

/// A value of a type that is `T` as the type the caller names.
pub fn same<T: 'static, U: 'static>(value: T) -> U {
    let boxed: Box<dyn std::any::Any> = Box::new(value);
    *boxed.downcast::<U>().expect("the same type")
}

/// A connection whose TLS the kernel handles both ways, which splice can relay.
pub type KernelStream = TlsStream<TcpStream>;

#[cfg(feature = "unstable-ktls")]
impl ours_net_sys::splice::KernelTls for KernelStream {
    fn socket(&self) -> &TcpStream {
        self.get_ref()
    }

    fn poll_record(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<ours_net_sys::splice::Record>> {
        self.poll_kernel_record(cx)
    }

    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self).poll_shutdown(cx)
    }
}

#[cfg(not(feature = "unstable-ktls"))]
impl TlsStream<TcpStream> {
    /// The typed stream is shared with software TLS; kernel handover is not in this build.
    pub fn poll_kernel(
        &mut self,
        _cx: &mut Context<'_>,
        tx: bool,
        rx: bool,
    ) -> Poll<io::Result<()>> {
        if tx || rx {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "kTLS is not built in: it is unstable; build with `--features unstable-ktls`",
            )))
        } else {
            Poll::Ready(Ok(()))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::schedule::SUITES;

    #[test]
    fn a_secret_is_kept_for_its_age_only() {
        let suite = SUITES[0];
        let secret = |byte: u8| vec![byte; suite.hash.len()];
        let secrets = Secrets::default();
        let start = Instant::now();
        secrets.keep(start, &secret(1));
        secrets.keep(start, &secret(2));
        assert_eq!(
            secrets.matching(&Keys::new(suite, secret(1))),
            Some(secret(1))
        );
        secrets.keep(start + SECRET_AGE + Duration::from_secs(1), &secret(3));
        assert_eq!(secrets.matching(&Keys::new(suite, secret(2))), None);
        assert_eq!(
            secrets.matching(&Keys::new(suite, secret(3))),
            Some(secret(3))
        );
    }

    /// A burst of handshakes that end while a connection's own does leaves its secret logged.
    #[test]
    fn a_secret_outlasts_a_burst_of_others() {
        let suite = SUITES[0];
        let secret = |n: u16| {
            let mut secret = vec![0; suite.hash.len()];
            secret[..2].copy_from_slice(&n.to_be_bytes());
            secret
        };
        let secrets = Secrets::default();
        let now = Instant::now();
        secrets.keep(now, &secret(0));
        for n in 1..=4096 {
            secrets.keep(now, &secret(n));
        }
        assert_eq!(
            secrets.matching(&Keys::new(suite, secret(0))),
            Some(secret(0))
        );
    }
}
