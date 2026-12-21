//! The `socks` inbound: SOCKS4, SOCKS4a and SOCKS5 on one TCP port, CONNECT and UDP ASSOCIATE
//! (`protocol/socks/inbound.go` and sing's `HandleConnectionEx`).

use std::collections::HashMap;
use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;
use subtle::ConstantTimeEq;

use crate::socks::options::SocksInboundOptions;
use ours_api::component::{ComponentId, ComponentKind};
use ours_api::dispatch::UDP_TIMEOUT;
use ours_api::session::unmap;
use ours_api::shard::Handover;
use ours_api::stream::{ReadForm, Side, Splice, WriteForm};
use ours_api::{
    BoxFuture, Dispatch, Inbound, Metadata, Network, PacketConn, ShardInfo, SocketIdentity, Stream,
};
use ours_codec::types::User;
use ours_net_sys::SocketOptions;
use ours_runtime::listen::{self, Binding, Tasks};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tracing::info;

use crate::socks::associate::Associate;
use crate::socks::socks4;
use crate::socks::socks5;
use crate::socks::wire::Wire;

const TYPE: &str = "socks";

/// The longest handshake message any version reads, the credentials and the request included.
const MAX_HANDSHAKE: usize = 1024;

/// Users by name with the passwords each accepts: sing-box's `auth.Authenticator`, where a name
/// written twice accepts either password. A list with no users asks for no credentials.
type Users = crate::users::Users<String, Vec<String>>;
type Passwords = HashMap<String, Vec<String>>;

fn passwords_of(users: &[User]) -> Passwords {
    let mut passwords: Passwords = HashMap::new();
    for user in users {
        passwords
            .entry(user.username.clone())
            .or_default()
            .push(user.password.clone());
    }
    passwords
}

/// Whether the inbound asks for credentials: sing-box's authenticator is `nil` only when the
/// configuration lists no users.
fn required(users: &Passwords) -> bool {
    !users.is_empty()
}

fn verify(users: &Passwords, username: &str, password: &str) -> bool {
    users.get(username).is_some_and(|passwords| {
        passwords
            .iter()
            .any(|known| bool::from(known.as_bytes().ct_eq(password.as_bytes())))
    })
}

pub struct SocksInbound {
    id: ComponentId,
    tag: Arc<str>,
    listen: SocketAddr,
    socket: SocketOptions,
    identity: Option<SocketIdentity>,
    users: Users,
    udp_timeout: Duration,
    detour: String,
    tasks: Tasks,
}

pub fn build(
    tag: &str,
    options: &SocksInboundOptions,
    services: &ours_api::Services,
) -> Result<Arc<dyn Inbound>, String> {
    let listen = &options.listen;
    if options.domain_resolver.is_some() {
        return Err("domain_resolver: not implemented yet".to_string());
    }
    // sing-box listens on `::` when no address is given.
    let address = match &listen.listen {
        Some(addr) => addr.0.to_std().ok_or("listen: invalid address")?,
        None => Ipv6Addr::UNSPECIFIED.into(),
    };
    let udp_timeout = u64::try_from(listen.listener.udp.timeout.0.as_nanos())
        .ok()
        .filter(|&nanos| nanos > 0);
    Ok(Arc::new(SocksInbound {
        id: ComponentId::new(ComponentKind::Inbound, tag),
        tag: tag.into(),
        listen: SocketAddr::new(address, listen.listen_port),
        socket: listen.socket_options(services)?,
        identity: listen.socket_identity(),
        users: Users::new(passwords_of(&options.users)),
        udp_timeout: udp_timeout.map_or(UDP_TIMEOUT, Duration::from_nanos),
        detour: listen.detour.clone(),
        tasks: Tasks::default(),
    }))
}

impl SocksInbound {
    fn warn_if_open(&self, requires_auth: bool) {
        if !requires_auth && !self.listen.ip().is_loopback() {
            tracing::warn!(
                "inbound/{}[{}]: proxy listens on {} without authentication",
                TYPE,
                self.tag,
                self.listen
            );
        }
    }
}

impl Inbound for SocksInbound {
    fn socket_identity(&self) -> Option<SocketIdentity> {
        self.identity.clone()
    }

    fn start(
        &self,
        dispatcher: Arc<dyn Dispatch>,
        shard: &ShardInfo,
        sockets: &Handover,
    ) -> io::Result<()> {
        let mut binding = Binding::new(&self.id, self.listen, &self.socket, shard, sockets);
        let listener = binding.tcp()?;
        if shard.index == 0 {
            info!(
                "inbound/{TYPE}[{}]: tcp server started at {}",
                self.tag,
                listener.local_addr()?
            );
            self.warn_if_open(required(&self.users.load()));
        }
        let shared = Arc::new(Shared {
            kind: TYPE,
            tag: Arc::clone(&self.tag),
            users: self.users.clone(),
            udp_timeout: self.udp_timeout,
            dispatcher: ours_api::detour::detour(dispatcher, &self.detour),
            options: self.socket.clone(),
        });
        binding.keep();
        self.tasks.spawn(accept(listener, shared));
        Ok(())
    }

    fn inject(
        &self,
        dispatcher: &Arc<dyn Dispatch>,
        stream: Stream,
        source: SocketAddr,
    ) -> io::Result<()> {
        let shared = Shared {
            kind: TYPE,
            tag: Arc::clone(&self.tag),
            users: self.users.clone(),
            udp_timeout: self.udp_timeout,
            dispatcher: ours_api::detour::detour(Arc::clone(dispatcher), &self.detour),
            options: self.socket.clone(),
        };
        listen::serve_injected(&self.socket, async move {
            if let Err(error) = serve(stream, source, &shared).await {
                listen::refused(&format!("inbound/{TYPE}[{}]", shared.tag), source, &error);
            }
        });
        Ok(())
    }

    /// Users change without touching the socket: connections opened after the reload check the
    /// new list, the ones running stay as they were authorised.
    fn hot_changed(&self, blocks: &ours_api::config::Blocks) {
        if let Ok(options) = blocks.protocol::<SocksInboundOptions>() {
            if required(&self.users.load()) && options.users.is_empty() {
                self.warn_if_open(false);
            }
            self.users.replace(passwords_of(&options.users));
        }
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        self.tasks.close()
    }
}

/// What the connections of one shard share.
struct Shared {
    /// What the connections are logged and matched as: `socks`, or `mixed` when served for it.
    kind: &'static str,
    tag: Arc<str>,
    users: Users,
    udp_timeout: Duration,
    dispatcher: Arc<dyn Dispatch>,
    options: SocketOptions,
}

async fn accept(listener: TcpListener, shared: Arc<Shared>) {
    let name = Arc::from(format!("inbound/{TYPE}[{}]", shared.tag));
    let options = shared.options.clone();
    listen::accept(listener, name, options, move |stream, source| {
        let shared = Arc::clone(&shared);
        let source = unmap(source);
        async move {
            if let Err(error) = serve(Stream::Tcp(stream), source, &shared).await {
                listen::refused(&format!("inbound/{TYPE}[{}]", shared.tag), source, &error);
            }
        }
    })
    .await
}

/// SOCKS on connections another inbound accepted: the mixed inbound reads the start of a
/// connection to tell SOCKS from HTTP and hands a SOCKS one over with what it read.
pub struct Accepted {
    tag: Arc<str>,
    users: Users,
    options: SocketOptions,
}

impl Accepted {
    pub fn new(tag: &str, users: &[User], options: SocketOptions) -> Accepted {
        Accepted {
            tag: tag.into(),
            users: Users::new(passwords_of(users)),
            options,
        }
    }

    /// Connections opened after this authenticate against `users`.
    pub fn set_users(&self, users: &[User]) {
        self.users.replace(passwords_of(users));
    }

    /// Serves SOCKS on `stream`, of which the accepting inbound already read `read`.
    pub async fn serve(
        &self,
        stream: TcpStream,
        read: Vec<u8>,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatch>,
        udp_timeout: Duration,
    ) -> io::Result<()> {
        let shared = Shared {
            kind: "mixed",
            tag: Arc::clone(&self.tag),
            users: self.users.clone(),
            udp_timeout,
            dispatcher,
            options: self.options.clone(),
        };
        serve_read(
            Reader {
                stream: Stream::Tcp(stream),
                buffer: read,
            },
            unmap(source),
            &shared,
        )
        .await
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Reads the handshake off a connection, keeping what follows it.
///
/// The first byte says which version the client speaks, and each message of a version is read
/// only as far as it goes: a SOCKS4 request is NUL-terminated, a SOCKS5 request carries an
/// address. What came after the handshake is handed back with the connection.
struct Reader {
    stream: Stream,
    buffer: Vec<u8>,
}

impl Reader {
    /// The first byte, read on its own so the version can choose what follows; it stays in the
    /// buffer, since each message parser expects the version where its format puts it.
    async fn version(&mut self) -> io::Result<u8> {
        if let Some(&byte) = self.buffer.first() {
            return Ok(byte);
        }
        let mut byte = [0u8; 1];
        listen::handshake(self.stream.read_exact(&mut byte)).await?;
        self.buffer.push(byte[0]);
        Ok(byte[0])
    }

    /// Reads until `parse` has a whole message, then returns it with its length.
    async fn message<T>(
        &mut self,
        mut parse: impl FnMut(&[u8]) -> Result<Option<(T, usize)>, Wire>,
    ) -> io::Result<T> {
        let mut chunk = [0u8; 512];
        loop {
            match parse(&self.buffer) {
                Ok(Some((message, used))) => {
                    self.buffer.drain(..used);
                    return Ok(message);
                }
                Ok(None) => {}
                Err(error) => return Err(error.into()),
            }
            if self.buffer.len() > MAX_HANDSHAKE {
                return Err(invalid("handshake message too long"));
            }
            let read = listen::handshake(self.stream.read(&mut chunk)).await?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }
}

async fn serve(stream: Stream, source: SocketAddr, shared: &Shared) -> io::Result<()> {
    serve_read(
        Reader {
            stream,
            buffer: Vec::new(),
        },
        source,
        shared,
    )
    .await
}

async fn serve_read(mut reader: Reader, source: SocketAddr, shared: &Shared) -> io::Result<()> {
    match reader.version().await? {
        socks4::VERSION => serve4(reader, source, shared).await,
        socks5::VERSION => serve5(reader, source, shared).await,
        version => Err(invalid(format!("unknown SOCKS version: {version}"))),
    }
}

async fn route_connection(
    stream: SocksStream,
    mut metadata: Metadata,
    shared: &Shared,
) -> io::Result<()> {
    listen::handshake_done();
    let version = match &metadata.destination {
        ours_api::Destination::Domain(name, _) if name.as_ref() == "sp.udp-over-tcp.arpa" => {
            Some(1)
        }
        ours_api::Destination::Domain(name, _) if name.as_ref() == "sp.v2.udp-over-tcp.arpa" => {
            Some(2)
        }
        _ => None,
    };
    let Some(version) = version else {
        shared
            .dispatcher
            .route_stream(Stream::Spliced(Box::new(stream)), metadata);
        return Ok(());
    };
    let mut conn = tokio::time::timeout(
        shared.udp_timeout,
        ours_uot::PacketStream::server(Stream::Spliced(Box::new(stream)), version),
    )
    .await??;
    metadata.network = Network::Udp;
    metadata.destination =
        tokio::time::timeout(shared.udp_timeout, conn.first_destination()).await??;
    shared
        .dispatcher
        .route_packet(Box::new(conn), metadata, shared.udp_timeout);
    Ok(())
}

async fn serve4(mut reader: Reader, source: SocketAddr, shared: &Shared) -> io::Result<()> {
    let request = reader.message(socks4::read_request).await?;
    if request.command != socks4::COMMAND_CONNECT {
        // sing-box answers every SOCKS4 refusal with one code and closes at once.
        let _ = reader
            .stream
            .write_all(&socks4::write_response(&socks4::Response::rejected()))
            .await;
        return Err(invalid(format!(
            "socks4: unsupported command {}",
            request.command
        )));
    }
    let users = shared.users.load();
    if required(&users) && !verify(&users, &request.username, "") {
        let _ = reader
            .stream
            .write_all(&socks4::write_response(&socks4::Response::rejected()))
            .await;
        return Err(invalid(format!(
            "socks4: authentication failed, username={}",
            request.username
        )));
    }
    let label = if request.username.is_empty() {
        String::new()
    } else {
        format!("[{}] ", request.username)
    };
    info!(
        "inbound/{}[{}]: {label}inbound connection to {}",
        shared.kind, shared.tag, request.destination
    );
    let mut metadata = Metadata::new(
        Arc::clone(&shared.tag),
        shared.kind,
        Network::Tcp,
        source,
        request.destination,
    );
    // Without users the name is whatever the client sent: no user to route or count by.
    if required(&users) {
        metadata.learn().user = Some(Arc::from(request.username.as_str()));
    }
    let stream = SocksStream::server(reader, socks4::VERSION);
    route_connection(stream, metadata, shared).await
}

async fn serve5(mut reader: Reader, source: SocketAddr, shared: &Shared) -> io::Result<()> {
    let users = shared.users.load();
    let greeting = reader.message(socks5::read_auth_request).await?;
    let method = if required(&users) {
        if !greeting.methods.contains(&socks5::AUTH_USERNAME_PASSWORD) {
            // sing-box writes the refusal twice, first without a method and then with the one it
            // would have asked for.
            let mut response = socks5::write_auth_response(socks5::AUTH_NO_ACCEPTABLE).to_vec();
            response
                .extend_from_slice(&socks5::write_auth_response(socks5::AUTH_USERNAME_PASSWORD));
            let _ = reader.stream.write_all(&response).await;
            return Err(invalid("socks5: no acceptable authentication method"));
        }
        socks5::AUTH_USERNAME_PASSWORD
    } else {
        socks5::AUTH_NONE
    };
    reader
        .stream
        .write_all(&socks5::write_auth_response(method))
        .await?;
    let user = if method == socks5::AUTH_USERNAME_PASSWORD {
        let auth = reader.message(socks5::read_auth).await?;
        let accepted = verify(&users, &auth.username, &auth.password);
        let status = if accepted {
            socks5::AUTH_STATUS_SUCCESS
        } else {
            socks5::AUTH_STATUS_FAILURE
        };
        reader
            .stream
            .write_all(&socks5::write_auth_status(status))
            .await?;
        if !accepted {
            // sing-box logs the password too; ours keeps it out of the log.
            return Err(invalid(format!(
                "socks5: authentication failed, username={}",
                auth.username
            )));
        }
        Some(auth.username)
    } else {
        None
    };
    let request = reader.message(socks5::read_request).await?;
    match request.command {
        socks5::COMMAND_CONNECT => {
            let label = user
                .as_deref()
                .map_or(String::new(), |user| format!("[{user}] "));
            info!(
                "inbound/{}[{}]: {label}inbound connection to {}",
                shared.kind, shared.tag, request.destination
            );
            let mut metadata = Metadata::new(
                Arc::clone(&shared.tag),
                shared.kind,
                Network::Tcp,
                source,
                request.destination,
            );
            if let Some(user) = &user {
                metadata.learn().user = Some(Arc::from(user.as_str()));
            }
            let stream = SocksStream::server(reader, socks5::VERSION);
            route_connection(stream, metadata, shared).await
        }
        socks5::COMMAND_UDP_ASSOCIATE => {
            let label = user
                .as_deref()
                .map_or(String::new(), |user| format!("[{user}] "));
            info!(
                "inbound/{}[{}]: {label}inbound packet connection",
                shared.kind, shared.tag
            );
            listen::handshake_done();
            associate(reader, source, shared, user).await
        }
        command => {
            let _ = reader
                .stream
                .write_all(&socks5::write_response(&socks5::Response::failure(
                    socks5::REPLY_UNSUPPORTED,
                )))
                .await;
            Err(invalid(format!("socks5: unsupported command {command}")))
        }
    }
}

/// Serves UDP ASSOCIATE: binds a socket where the client was told to send, replies with its
/// address and routes the flow from the first datagram. The session ends when the client closes
/// the TCP connection that asked for it.
async fn associate(
    mut reader: Reader,
    source: SocketAddr,
    shared: &Shared,
    user: Option<String>,
) -> io::Result<()> {
    // The socket takes the family of the client's address, as sing-box's listener does.
    // A listener in a namespace answers there: the client reaches nothing else.
    let socket = match ours_net_sys::bind_udp_in_async(
        &shared.options,
        shared.options.netns.as_deref(),
        Some(ours_net_sys::Family::of(source)),
    )
    .await
    {
        Ok((socket, _)) => socket,
        // sing-box reports a failed bind by closing, without a reply.
        Err(error) => {
            return Err(io::Error::new(
                error.kind(),
                format!("socks5: listen udp: {error}"),
            ));
        }
    };
    let mut bind = unmap(socket.local_addr()?);
    // Clients send to the address in the reply as given (sing-box dials it), so an unspecified
    // one is replaced with the address the client reached us on, as Xray does.
    if bind.ip().is_unspecified()
        && let Stream::Tcp(tcp) = &reader.stream
    {
        bind.set_ip(unmap(tcp.local_addr()?).ip());
    }
    reader
        .stream
        .write_all(&socks5::write_response(&socks5::Response::success(bind)))
        .await?;
    let mut associate = Associate::server(
        socket,
        Some(SocketAddr::new(source.ip(), 0)),
        reader.stream,
        false,
    );
    // The flow is routed for the first packet, as sing-box reads one before handing it over.
    let first = tokio::time::timeout(
        shared.udp_timeout,
        std::future::poll_fn(|cx| PacketConn::poll_recv(&mut associate, cx)),
    )
    .await;
    let first = match first {
        Ok(Ok(first)) => first,
        Ok(Err(error)) => {
            return Err(io::Error::new(
                error.kind(),
                format!("socks5: read first packet: {error}"),
            ));
        }
        Err(_) => return Ok(()),
    };
    let mut metadata = Metadata::new(
        Arc::clone(&shared.tag),
        shared.kind,
        Network::Udp,
        source,
        first.1.clone(),
    );
    if let Some(user) = &user {
        metadata.learn().user = Some(Arc::from(user.as_str()));
    }
    let mut queued = std::collections::VecDeque::new();
    queued.push_back(first);
    let conn = ours_api::stream::Queued::new(queued, Box::new(associate));
    shared
        .dispatcher
        .route_packet(Box::new(conn), metadata, shared.udp_timeout);
    Ok(())
}

/// The reply names the address the connection went to, which is only known once the outbound has
/// connected; so it goes out with the first byte the connection moves, as sing-box's `LazyConn`
/// writes it. Until then neither direction is spliced.
pub struct SocksStream {
    stream: Stream,
    version: u8,
    /// What the client sent after its handshake, returned before anything read from the socket.
    pending: Vec<u8>,
    pending_at: usize,
    wrote_reply: bool,
    /// How much of the reply went out, across writes that took only part of it.
    reply_at: usize,
    /// The local address the reply names: the inbound's, since the outbound's local address is
    /// not visible from here.
    bind: SocketAddr,
}

impl SocksStream {
    fn server(reader: Reader, version: u8) -> SocksStream {
        let bind = match &reader.stream {
            Stream::Tcp(tcp) => tcp.local_addr().ok(),
            _ => None,
        }
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        SocksStream {
            stream: reader.stream,
            version,
            pending: reader.buffer,
            pending_at: 0,
            wrote_reply: false,
            reply_at: 0,
            bind,
        }
    }

    /// The reply bytes for `bind`.
    fn reply(&self) -> Vec<u8> {
        match self.version {
            socks4::VERSION => socks4::write_response(&socks4::Response::granted(self.bind)),
            _ => socks5::write_response(&socks5::Response::success(self.bind)),
        }
    }

    /// Sends the reply if it has not gone yet; `Pending` while the socket cannot take it.
    fn poll_reply(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.wrote_reply {
            return Poll::Ready(Ok(()));
        }
        let reply = self.reply();
        while self.reply_at < reply.len() {
            match Pin::new(&mut self.stream).poll_write(cx, &reply[self.reply_at..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(written)) => self.reply_at += written,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.wrote_reply = true;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SocksStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Reading the client's data is the moment the connection moves; the reply goes first.
        ready!(this.poll_reply(cx))?;
        if this.pending_at < this.pending.len() {
            let n = buf.remaining().min(this.pending.len() - this.pending_at);
            buf.put_slice(&this.pending[this.pending_at..this.pending_at + n]);
            this.pending_at += n;
            if this.pending_at == this.pending.len() {
                this.pending = Vec::new();
                this.pending_at = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for SocksStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_reply(cx))?;
        Pin::new(&mut this.stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_reply(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_reply(cx))?;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

impl Drop for SocksStream {
    /// A connection the routing or the outbound refused ends without the reply ever being
    /// written. sing-box's `LazyConn` answers the client with a rejection before it closes; ours
    /// can no longer see why the connection failed, so it answers the general failure.
    fn drop(&mut self) {
        if self.wrote_reply {
            return;
        }
        let response = match self.version {
            socks4::VERSION => socks4::write_response(&socks4::Response::rejected()),
            _ => socks5::write_response(&socks5::Response::failure(socks5::REPLY_FAILURE)),
        };
        match &mut self.stream {
            Stream::Tcp(tcp) => drop(tcp.try_write(&response)),
            stream => drop(
                Pin::new(stream).poll_write(&mut Context::from_waker(Waker::noop()), &response),
            ),
        }
    }
}

impl Splice for SocksStream {
    // Only a socket is spliced: another stream may hold bytes of its own that a splice would skip.
    fn read_form(&mut self) -> ReadForm<'_> {
        match &self.stream {
            Stream::Tcp(tcp) if self.wrote_reply && self.pending.is_empty() => {
                ReadForm::Raw(Side::Tcp(tcp))
            }
            _ => ReadForm::Copy,
        }
    }

    fn take_read_pending(&mut self) -> Vec<u8> {
        let rest = self.pending[self.pending_at..].to_vec();
        self.pending = Vec::new();
        self.pending_at = 0;
        rest
    }

    fn write_form(&mut self) -> WriteForm<'_> {
        match &self.stream {
            Stream::Tcp(tcp) if self.wrote_reply => WriteForm::Raw(Side::Tcp(tcp)),
            _ => WriteForm::Copy,
        }
    }

    fn take_write_head(&mut self) -> Vec<u8> {
        self.wrote_reply
            .then(Vec::new)
            .unwrap_or_else(|| self.reply())
    }

    fn put_back(&mut self, mut data: Vec<u8>) {
        // Sniffing reads before the relay: what it read goes before what the handshake left.
        data.extend_from_slice(&self.pending[self.pending_at..]);
        self.pending = data;
        self.pending_at = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncWriteExt;

    /// Takes one byte, then makes the next write wait, and so on.
    struct Halting {
        written: Arc<Mutex<Vec<u8>>>,
        wait: bool,
    }

    impl AsyncRead for Halting {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Halting {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.wait = !self.wait;
            if self.wait {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.written.lock().unwrap().push(buf[0]);
            Poll::Ready(Ok(1))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn a_reply_written_in_parts_goes_out_once() {
        let written = Arc::new(Mutex::new(Vec::new()));
        let stream = Stream::Boxed(Box::new(Halting {
            written: Arc::clone(&written),
            wait: false,
        }));
        let reader = Reader {
            stream,
            buffer: Vec::new(),
        };
        let mut socks = SocksStream::server(reader, socks5::VERSION);
        let reply = socks.reply();
        socks.write_all(b"x").await.unwrap();
        let expected = [reply, b"x".to_vec()].concat();
        assert_eq!(*written.lock().unwrap(), expected);
    }
}
