//! The servers queries go to (`dns/transport` in sing-box 1.14.4): plain DNS over UDP and TCP,
//! the system's resolvers, hosts files and fake addresses.

#[cfg(feature = "tcp")]
use ours_api::lock;
#[cfg(feature = "udp")]
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
#[cfg(feature = "tcp")]
use std::sync::Mutex;

#[cfg(feature = "tcp")]
use ours_api::Stream;
use ours_api::{BoxFuture, Outbounds};
use ours_dns_types::options::DNSServerOptions;
use ours_dns_types::options::DNSTransportOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "udp")]
use tokio::sync::{mpsc, oneshot};
#[cfg(feature = "udp")]
use tracing::{debug, info};

#[cfg(any(
    feature = "udp",
    feature = "tcp",
    feature = "https",
    feature = "quic",
    feature = "h3"
))]
#[allow(
    dead_code,
    reason = "address resolution helpers are shared by independent transports"
)]
mod address;
#[cfg(feature = "https")]
mod https;
#[cfg(any(feature = "quic", feature = "h3"))]
mod quic;
#[cfg(feature = "tls")]
mod tls;
#[cfg(feature = "tcp")]
use crate::dialer::Dialer;
#[cfg(feature = "udp")]
use crate::dialer::PacketSocket;
use crate::fakeip::FakeIp;
use crate::message::Message;
#[cfg(any(
    feature = "udp",
    feature = "tcp",
    feature = "https",
    feature = "quic",
    feature = "h3"
))]
use address::Address;

/// A DNS server.
pub trait Transport: Send + Sync {
    /// Its type, as configured.
    fn kind(&self) -> &'static str;

    fn tag(&self) -> &str;

    /// Sends a query and waits for its answer, however long that takes: callers set the timeout.
    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message, String>>;

    /// What else, beside the query, the answer depends on: a cached answer is only good while
    /// this stays the same.
    fn environment(&self) -> Vec<String> {
        Vec::new()
    }

    fn fake_ip(&self) -> Option<&Arc<FakeIp>> {
        None
    }
}

/// Builds a server of the types this build has, dialing directly with the dialers in `_context`.
pub fn build_with_context(
    _tag: &str,
    options: &DNSServerOptions,
    _outbounds: &Outbounds<'_>,
    _namespaces: &ours_net_sys::netns::Namespaces,
    _context: &ours_api::DnsContext,
) -> Result<Arc<dyn Transport>, String> {
    let Some(typed) = &options.options else {
        return Err("missing type".to_string());
    };
    match typed {
        #[cfg(feature = "udp")]
        DNSTransportOptions::UDP(remote) => Ok(Arc::new(Udp::new(
            _tag,
            Address::new(remote, 53, _context)?,
            Arc::new(Dialer::new(
                &remote.local.dialer,
                _outbounds,
                _namespaces,
                &_context.services,
            )?),
        ))),
        #[cfg(feature = "tcp")]
        DNSTransportOptions::TCP(remote) => Ok(Arc::new(Tcp::new(
            _tag,
            Address::new(remote, 53, _context)?,
            Arc::new(Dialer::new(
                &remote.local.dialer,
                _outbounds,
                _namespaces,
                &_context.services,
            )?),
        ))),
        #[cfg(feature = "tls")]
        DNSTransportOptions::TLS(options) => Ok(Arc::new(tls::build(
            _tag,
            options,
            _outbounds,
            _namespaces,
            _context,
        )?)),
        #[cfg(feature = "https")]
        DNSTransportOptions::HTTPS(options) => Ok(Arc::new(https::build(
            _tag,
            options,
            _outbounds,
            _namespaces,
            _context,
        )?)),
        #[cfg(feature = "quic")]
        DNSTransportOptions::QUIC(options) => Ok(Arc::new(quic::build_quic(
            _tag,
            options,
            _outbounds,
            _namespaces,
            _context,
        )?)),
        #[cfg(feature = "h3")]
        DNSTransportOptions::HTTP3(options) => Ok(Arc::new(quic::build_h3(
            _tag,
            options,
            _outbounds,
            _namespaces,
            _context,
        )?)),
        #[cfg(feature = "local")]
        DNSTransportOptions::Local(local) => Ok(Arc::new(crate::local::Local::new(
            _tag,
            local,
            _outbounds,
            _namespaces,
            _context,
        )?)),
        #[cfg(feature = "mdns")]
        DNSTransportOptions::MDNS(mdns) => Ok(Arc::new(crate::mdns::Mdns::new(_tag, mdns)?)),
        DNSTransportOptions::DHCP(_) => {
            Err("DNS server type `dhcp` is not supported (deferred)".to_string())
        }
        #[cfg(feature = "hosts")]
        DNSTransportOptions::Hosts(hosts) => Ok(Arc::new(crate::hosts::Hosts::new(_tag, hosts)?)),
        #[cfg(feature = "fakeip")]
        DNSTransportOptions::FakeIP(fakeip) => {
            Ok(Arc::new(crate::fakeip::Transport::new(_tag, fakeip)?))
        }
        #[allow(
            unreachable_patterns,
            reason = "reached when a transport's feature is off"
        )]
        _ => Err(unavailable(&options.type_name)),
    }
}

/// A query ID nobody can guess, so a forged answer cannot match it.
#[cfg(feature = "tcp")]
fn random_id() -> u16 {
    let mut bytes = [0; 2];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
        .expect("the system has randomness");
    u16::from_be_bytes(bytes)
}

/// Plain DNS over UDP: one socket for every query, answers told apart by ID. An answer cut
/// short is asked for again over TCP.
#[cfg(feature = "udp")]
pub(crate) struct Udp {
    tag: String,
    server: Address,
    dialer: Arc<Dialer>,
    socket: tokio::sync::Mutex<Option<mpsc::UnboundedSender<Pending>>>,
    tcp: Tcp,
}

/// A query on its way, and where its answer goes.
#[cfg(feature = "udp")]
struct Pending {
    query: Vec<u8>,
    question: Option<crate::Question>,
    answer: oneshot::Sender<Result<Message, String>>,
}

#[cfg(feature = "udp")]
impl Udp {
    pub fn new(tag: &str, server: impl Into<Address>, dialer: Arc<Dialer>) -> Udp {
        let server = server.into();
        Udp {
            tag: tag.to_string(),
            server: server.clone(),
            tcp: Tcp::new(tag, server, Arc::clone(&dialer)),
            dialer,
            socket: Default::default(),
        }
    }

    /// The socket's queue, opening the socket first if there is none or it failed.
    async fn queue(&self) -> Result<mpsc::UnboundedSender<Pending>, String> {
        let mut socket = self.socket.lock().await;
        if let Some(queue) = socket.as_ref().filter(|queue| !queue.is_closed()) {
            return Ok(queue.clone());
        }
        let opened = self
            .server
            .packet(&self.dialer)
            .await
            .map_err(|error| format!("dial UDP connection: {error}"))?;
        let (queue, pending) = mpsc::unbounded_channel();
        ours_api::task::spawn(serve(opened, pending));
        *socket = Some(queue.clone());
        Ok(queue)
    }

    pub async fn query(&self, query: &Message) -> Result<Message, String> {
        let (answer, answered) = oneshot::channel();
        self.queue()
            .await?
            .send(Pending {
                query: query.write(),
                question: query.questions.first().cloned(),
                answer,
            })
            .map_err(|_| "UDP connection closed".to_string())?;
        let mut response = answered
            .await
            .map_err(|_| "UDP connection closed".to_string())??;
        response.id = query.id;
        if response.truncated() {
            info!("response truncated, retrying with TCP");
            return self.tcp.query(query).await;
        }
        Ok(response)
    }
}

#[cfg(feature = "udp")]
impl Transport for Udp {
    fn kind(&self) -> &'static str {
        "udp"
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message, String>> {
        Box::pin(self.query(query))
    }
}

/// How many queries one socket keeps waiting for an answer: each takes one of 65536 IDs, and a
/// new ID must stay quick to find among the free ones.
#[cfg(feature = "udp")]
const MAX_WAITING: usize = 4096;

/// How long a query waits for its answer before it is sent again, and how many times it is: a
/// lost datagram must not cost the caller its whole timeout.
#[cfg(feature = "udp")]
const RESEND: std::time::Duration = std::time::Duration::from_secs(1);
#[cfg(feature = "udp")]
const RESENDS: u8 = 3;
/// How many queries in a row may go unanswered after every resend before the socket is
/// dropped: a path that lost its way without an ICMP error (an expired NAT or proxy session)
/// would otherwise keep it forever.
#[cfg(feature = "udp")]
const SILENT: u8 = 3;

/// A query sent, and where its answer goes.
#[cfg(feature = "udp")]
struct Waiting {
    query: Vec<u8>,
    question: Option<crate::Question>,
    answer: oneshot::Sender<Result<Message, String>>,
    sent: tokio::time::Instant,
    resent: u8,
}

/// Whether `response` answers the question asked: an ID alone is 16 bits to guess.
#[cfg(feature = "udp")]
fn answers(question: Option<&crate::Question>, response: &Message) -> bool {
    match (question, response.questions.first()) {
        (None, _) => true,
        (Some(asked), Some(answered)) => {
            asked.qtype == answered.qtype
                && asked.qclass == answered.qclass
                && asked.name.eq_ignore_case(&answered.name)
        }
        (Some(_), None) => false,
    }
}

/// Sends what is queued and hands answers to whoever waits for their ID and question, until the
/// socket fails or the transport is gone. A query whose caller stopped waiting is forgotten.
#[cfg(feature = "udp")]
async fn serve(mut socket: PacketSocket, mut queue: mpsc::UnboundedReceiver<Pending>) {
    let mut waiting: HashMap<u16, Waiting> = HashMap::new();
    let mut resend = tokio::time::interval(RESEND / 2);
    resend.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut silent = 0;
    let failure = 'serve: loop {
        tokio::select! {
            pending = queue.recv() => {
                let Some(Pending { mut query, question, answer }) = pending else { return };
                waiting.retain(|_, waiting| !waiting.answer.is_closed());
                if waiting.len() >= MAX_WAITING {
                    let _ = answer.send(Err("too many queries in flight".to_string()));
                    continue;
                }
                // At most one ID in sixteen is taken, so this all but never runs out.
                let Some(id) = (0..64).map(|_| random_id()).find(|id| !waiting.contains_key(id)) else {
                    let _ = answer.send(Err("no free query ID".to_string()));
                    continue;
                };
                query[..2].copy_from_slice(&id.to_be_bytes());
                if let Err(error) = socket.send(&query).await {
                    let _ = answer.send(Err(format!("write request: {error}")));
                    break format!("write request: {error}");
                }
                waiting.insert(id, Waiting {
                    query,
                    question,
                    answer,
                    sent: tokio::time::Instant::now(),
                    resent: 0,
                });
            }
            now = resend.tick(), if !waiting.is_empty() => {
                waiting.retain(|_, waiting| !waiting.answer.is_closed());
                for waiting in waiting
                    .values_mut()
                    .filter(|waiting| waiting.resent < RESENDS && now >= waiting.sent + RESEND)
                {
                    if let Err(error) = socket.send(&waiting.query).await {
                        break 'serve format!("write request: {error}");
                    }
                    (waiting.sent, waiting.resent) = (now, waiting.resent + 1);
                }
                for waiting in waiting
                    .values_mut()
                    .filter(|waiting| waiting.resent == RESENDS && now >= waiting.sent + RESEND)
                {
                    waiting.resent += 1;
                    silent += 1;
                }
                if silent >= SILENT {
                    break format!("no answer to {SILENT} queries in a row");
                }
            }
            received = socket.recv() => {
                let data = match received {
                    Ok(data) => data,
                    Err(error) => break format!("read response: {error}"),
                };
                match Message::parse(&data) {
                    Ok(response) => {
                        if waiting.get(&response.id).is_some_and(|waiting| answers(waiting.question.as_ref(), &response))
                            && let Some(waiting) = waiting.remove(&response.id)
                        {
                            silent = 0;
                            let _ = waiting.answer.send(Ok(response));
                        } else {
                            debug!("discarded UDP response to no waiting query");
                        }
                    }
                    Err(error) => debug!("discarded malformed UDP response: {error}"),
                }
            }
        }
    };
    queue.close();
    for (_, waiting) in waiting {
        let _ = waiting.answer.send(Err(failure.clone()));
    }
}

/// Plain DNS over TCP. A connection carries one query at a time and is kept for the next.
#[cfg(feature = "tcp")]
pub(crate) struct Tcp {
    tag: String,
    server: Address,
    dialer: Arc<Dialer>,
    /// Kept connections, with when each was put back.
    idle: Mutex<Vec<(Stream, std::time::Instant)>>,
    tls: Option<Arc<dyn ours_api::tls::TlsClient>>,
}

/// How many idle connections to a server are kept.
#[cfg(feature = "tcp")]
const MAX_IDLE: usize = 2;
/// Parallel DoT queries must keep their warmed TLS sessions instead of repeating handshakes.
#[cfg(feature = "tcp")]
const MAX_TLS_IDLE: usize = 16;
/// A kept connection idle longer than this is not used again: after a sleep or a change of network
/// it is most likely dead without a FIN to say so.
#[cfg(feature = "tcp")]
const MAX_IDLE_AGE: std::time::Duration = std::time::Duration::from_secs(60);
/// How long a query waits on a kept connection before it goes on over a new one: a dead path takes
/// the query and never answers, and the client's own timeout would end the query first.
#[cfg(feature = "tcp")]
const KEPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

#[cfg(feature = "tcp")]
impl Tcp {
    pub fn new(tag: &str, server: impl Into<Address>, dialer: Arc<Dialer>) -> Tcp {
        Tcp {
            tag: tag.to_string(),
            server: server.into(),
            dialer,
            idle: Mutex::new(Vec::new()),
            tls: None,
        }
    }

    pub async fn query(&self, query: &Message) -> Result<Message, String> {
        let id = random_id();
        let mut request = query.write();
        request[..2].copy_from_slice(&id.to_be_bytes());
        let idle = {
            let mut idle = lock(&self.idle);
            idle.retain(|(_, kept)| kept.elapsed() < MAX_IDLE_AGE);
            idle.pop()
        };
        if let Some((stream, _)) = idle {
            match tokio::time::timeout(KEPT_TIMEOUT, self.on(stream, &request, id)).await {
                Ok(Ok(response)) => {
                    return Ok(Message {
                        id: query.id,
                        ..response
                    });
                }
                // Closed by the server: the others may still be good.
                Ok(Err(_)) => {}
                // Silent: the path is gone, and with it every connection kept on it.
                Err(_) => lock(&self.idle).clear(),
            }
        }
        let stream = self
            .server
            .stream(&self.dialer)
            .await
            .map_err(|error| format!("dial DNS connection: {error}"))?;
        let stream = if let Some(tls) = &self.tls {
            match stream {
                Stream::Tcp(tcp) => tls.connect_tcp(tcp, true).await,
                other => tls.connect(other).await,
            }
            .map_err(|e| format!("DNS TLS handshake: {e}"))?
        } else {
            stream
        };
        let response = self.on(stream, &request, id).await?;
        Ok(Message {
            id: query.id,
            ..response
        })
    }

    async fn on(&self, mut stream: Stream, request: &[u8], id: u16) -> Result<Message, String> {
        write_message(&mut stream, request)
            .await
            .map_err(|error| format!("write request: {error}"))?;
        let response = loop {
            let response = read_message(&mut stream)
                .await
                .map_err(|error| format!("read response: {error}"))?;
            if response.id == id {
                break response;
            }
        };
        let mut idle = lock(&self.idle);
        let limit = if self.tls.is_some() {
            MAX_TLS_IDLE
        } else {
            MAX_IDLE
        };
        if idle.len() < limit {
            idle.push((stream, std::time::Instant::now()));
        }
        Ok(response)
    }
}

#[cfg(feature = "tcp")]
impl Transport for Tcp {
    fn kind(&self) -> &'static str {
        if self.tls.is_some() { "tls" } else { "tcp" }
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn exchange<'a>(&'a self, query: &'a Message) -> BoxFuture<'a, Result<Message, String>> {
        Box::pin(self.query(query))
    }
}

/// Writes a message with its two-byte length in front, as DNS over TCP frames it.
pub async fn write_message(
    stream: &mut (impl AsyncWriteExt + Unpin),
    message: &[u8],
) -> io::Result<()> {
    let length = u16::try_from(message.len()).map_err(|_| io::Error::other("message too large"))?;
    stream
        .write_all(&[&length.to_be_bytes()[..], message].concat())
        .await?;
    stream.flush().await
}

/// Reads one length-framed message; sing-box takes nothing shorter than ten bytes.
pub async fn read_message(stream: &mut (impl AsyncReadExt + Unpin)) -> io::Result<Message> {
    let length = usize::from(stream.read_u16().await?);
    if length < 10 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dns: short read",
        ));
    }
    let mut data = vec![0; length];
    stream.read_exact(&mut data).await?;
    Message::parse(&data).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.0))
}

/// DNS transports included in this build.
pub const AVAILABLE: &[&str] = &[
    #[cfg(feature = "udp")]
    "udp",
    #[cfg(feature = "tcp")]
    "tcp",
    #[cfg(feature = "tls")]
    "tls",
    #[cfg(feature = "https")]
    "https",
    #[cfg(feature = "quic")]
    "quic",
    #[cfg(feature = "h3")]
    "h3",
    #[cfg(feature = "local")]
    "local",
    #[cfg(feature = "mdns")]
    "mdns",
    #[cfg(feature = "hosts")]
    "hosts",
    #[cfg(feature = "fakeip")]
    "fakeip",
];

fn unavailable(name: &str) -> String {
    if ![
        "udp", "tcp", "tls", "https", "quic", "h3", "local", "mdns", "hosts", "fakeip",
    ]
    .contains(&name)
    {
        return format!("DNS server type `{name}` is not implemented yet");
    }
    format!(
        "DNS transport `{name}` is unavailable in this build; available: {}",
        if AVAILABLE.is_empty() {
            "(none)".into()
        } else {
            AVAILABLE.join(", ")
        }
    )
}

#[cfg(any(feature = "https", feature = "h3"))]
fn http_target(path: &str) -> Result<String, String> {
    let path = if path.is_empty() { "/dns-query" } else { path };
    if !path.starts_with('/') {
        return Err("DNS HTTPS path must begin with /".into());
    }
    let raw = path.as_bytes();
    for (i, &b) in raw.iter().enumerate() {
        if b == b'%'
            && raw
                .get(i + 1..i + 3)
                .is_none_or(|pair| !pair.iter().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("invalid escape in DNS HTTPS path".into());
        }
    }
    let mut target = String::new();
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"/-_.~:@&=+$;,!'()*%".contains(&byte) {
            target.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut target, "%{byte:02X}");
        }
    }
    Ok(target)
}
