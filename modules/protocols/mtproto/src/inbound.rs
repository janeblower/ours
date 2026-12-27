use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use ours_api::access::InboundAccess;
use ours_api::component::{ComponentId, ComponentKind};
use ours_api::session::unmap;
use ours_api::shard::Handover;
use ours_api::stream::Prefixed;
use ours_api::{
    Access, BoxFuture, Dispatch, Inbound, Metadata, Network, ShardInfo, SocketIdentity, Stream,
};
use ours_net_sys::SocketOptions;
use ours_proto::fallback::Fallbacks;
use ours_runtime::listen::{self, Binding, Tasks};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

use crate::faketls::{self, Hello, Records, Seen};
use crate::obfs;
use crate::options::MtprotoInboundOptions;
use crate::relay::Relay;

const TYPE: &str = "mtproto";

struct User {
    /// The name, or the index when it has none; only a name goes into the metadata.
    label: Arc<str>,
    named: bool,
    access: Access,
}

type Table = HashMap<[u8; 16], Arc<User>>;
type Users = ours_proto::users::Users<[u8; 16], Arc<User>>;

fn secret_of(text: &str) -> Option<[u8; 16]> {
    let hex = match text.len() {
        32 => text,
        34.. if text.starts_with("ee") => text.get(2..34)?,
        _ => return None,
    };
    let mut secret = [0u8; 16];
    for (i, byte) in secret.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(secret)
}

fn users_of(options: &MtprotoInboundOptions, access: &InboundAccess) -> Result<Table, String> {
    let mut users = Table::new();
    for (index, user) in options.users.iter().enumerate() {
        let secret = secret_of(&user.secret)
            .ok_or_else(|| format!("users[{index}]: secret: 32 hex digits, or `ee` and those"))?;
        let named = !user.name.is_empty();
        let label = if named {
            Arc::from(user.name.as_str())
        } else {
            Arc::from(index.to_string())
        };
        let known = User {
            label,
            named,
            access: access.of(user),
        };
        if let Some(previous) = users.insert(secret, Arc::new(known)) {
            return Err(format!(
                "users[{index}]: secret already used by {}",
                previous.label
            ));
        }
    }
    if users.is_empty() {
        return Err("users is required".to_string());
    }
    Ok(users)
}

pub struct MtprotoInbound {
    id: ComponentId,
    tag: Arc<str>,
    listen: SocketAddr,
    socket: SocketOptions,
    identity: Option<SocketIdentity>,
    users: Users,
    access: InboundAccess,
    seen: Arc<Seen>,
    detour: String,
    fallbacks: Option<Arc<Fallbacks>>,
    ipv6: bool,
    clock: ours_clock::Clock,
    tasks: Tasks,
}

pub fn build(
    tag: &str,
    options: &MtprotoInboundOptions,
    services: &ours_api::Services,
) -> Result<Arc<dyn Inbound>, String> {
    let listen = &options.listen;
    let address = listen.address()?;
    let access = InboundAccess::new(tag, services);
    Ok(Arc::new(MtprotoInbound {
        id: ComponentId::new(ComponentKind::Inbound, tag),
        tag: tag.into(),
        listen: SocketAddr::new(address, listen.listen_port),
        socket: listen.socket_options(services)?,
        identity: listen.socket_identity(),
        users: Users::new(users_of(options, &access)?),
        access,
        seen: Arc::new(Seen::new()),
        detour: listen.detour.clone(),
        fallbacks: Fallbacks::new(&options.fallbacks)?.map(Arc::new),
        ipv6: options.ipv6,
        clock: ours_config::options::clock(services),
        tasks: Tasks::default(),
    }))
}

impl Inbound for MtprotoInbound {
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
        let listener = binding.tcp_server(&format!("inbound/{TYPE}[{}]", self.tag))?;
        if shard.index == 0
            && self.fallbacks.is_none()
            && !self.listen.ip().to_canonical().is_loopback()
        {
            warn!(
                "inbound/{TYPE}[{}]: no `fallbacks`: a probe's TLS handshake is cut off rather than answered by a real site; point `fallbacks` at the site the clients' secrets name",
                self.tag
            );
        }
        let shared = Shared {
            tag: Arc::clone(&self.tag),
            users: self.users.clone(),
            seen: Arc::clone(&self.seen),
            dispatcher: ours_api::detour::detour(dispatcher, &self.detour),
            fallbacks: self.fallbacks.clone(),
            ipv6: self.ipv6,
            clock: self.clock.clone(),
        };
        binding.keep();
        self.tasks
            .spawn(accept(listener, self.socket.clone(), Arc::new(shared)));
        Ok(())
    }

    fn validate_hot(&self, blocks: &ours_api::config::Blocks) -> Result<(), String> {
        users_of(blocks.protocol::<MtprotoInboundOptions>()?, &self.access).map(drop)
    }

    fn hot_changed(&self, blocks: &ours_api::config::Blocks) {
        if let Ok(options) = blocks.protocol::<MtprotoInboundOptions>()
            && let Ok(users) = users_of(options, &self.access)
        {
            self.users.replace(users);
        }
    }

    fn close(&self) -> BoxFuture<'static, ()> {
        self.tasks.close()
    }
}

struct Shared {
    tag: Arc<str>,
    users: Users,
    seen: Arc<Seen>,
    dispatcher: Arc<dyn Dispatch>,
    fallbacks: Option<Arc<Fallbacks>>,
    ipv6: bool,
    clock: ours_clock::Clock,
}

async fn accept(listener: TcpListener, options: SocketOptions, shared: Arc<Shared>) {
    let name = Arc::from(format!("inbound/{TYPE}[{}]", shared.tag));
    listen::accept(listener, name, options, move |stream, source| {
        let shared = Arc::clone(&shared);
        let source = unmap(source);
        info!(
            "inbound/{TYPE}[{}]: inbound connection from {source}",
            shared.tag
        );
        async move {
            if let Err(error) = serve(stream, source, &shared).await {
                listen::refused(&format!("inbound/{TYPE}[{}]", shared.tag), source, &error);
            }
        }
    })
    .await
}

async fn serve(tcp: TcpStream, source: SocketAddr, shared: &Shared) -> io::Result<()> {
    let local = tcp.local_addr().map(unmap)?;
    let accepted = listen::handshake(handshake(
        Stream::Tcp(tcp),
        &shared.users,
        &shared.seen,
        || shared.clock.unix_seconds(),
    ))
    .await?;
    listen::handshake_done();
    match accepted {
        Accepted::Mtproto { relay, dc, user } => {
            let destination = obfs::datacenter(dc, shared.ipv6);
            info!(
                "inbound/{TYPE}[{}]: [{}] inbound connection to DC {dc} at {destination}",
                shared.tag, user.label
            );
            let mut metadata = Metadata::new(
                Arc::clone(&shared.tag),
                TYPE,
                Network::Tcp,
                source,
                destination.into(),
            );
            let name = user.named.then(|| Arc::clone(&user.label));
            metadata.set_user(name, user.access.clone());
            shared
                .dispatcher
                .route_stream(Stream::Spliced(relay), metadata);
        }
        Accepted::Other { stream, read } => {
            let Some(target) = shared
                .fallbacks
                .as_ref()
                .and_then(|fallbacks| fallbacks.select("", "", &read))
            else {
                ours_proto::decoy::close(stream).await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "not a hello any user's secret signs",
                ));
            };
            info!(
                "inbound/{TYPE}[{}]: fallback connection to {}",
                shared.tag, target.destination
            );
            let mut pending = ours_proto::fallback::proxy_header(target.xver, source, local);
            pending.extend_from_slice(&read);
            let metadata = Metadata::new(
                Arc::clone(&shared.tag),
                TYPE,
                Network::Tcp,
                source,
                target.destination.clone(),
            );
            let stream = Prefixed::new(pending, Stream::Boxed(Box::new(stream)));
            shared
                .dispatcher
                .route_stream(Stream::Boxed(Box::new(stream)), metadata);
        }
    }
    Ok(())
}

enum Accepted {
    Mtproto {
        relay: Box<Relay>,
        dc: i16,
        user: Arc<User>,
    },
    /// Not a hello a user's secret signs: what was read of it, for a fallback.
    Other { stream: Stream, read: Vec<u8> },
}

async fn handshake(
    mut stream: Stream,
    users: &Users,
    seen: &Seen,
    now: impl Fn() -> u64,
) -> io::Result<Accepted> {
    let mut read = vec![0u8; faketls::HEADER];
    stream.read_exact(&mut read).await?;
    let header: [u8; faketls::HEADER] = read[..].try_into().expect("a header");
    let Some(length) = faketls::hello_length(&header) else {
        return Ok(Accepted::Other { stream, read });
    };
    read.resize(faketls::HEADER + length, 0);
    stream.read_exact(&mut read[faketls::HEADER..]).await?;
    // Read only now: a connection opened ahead of its hello must not lend it its own time, past
    // which `seen` has let the random go.
    let now = now();
    // A replayed hello is a prober's: it gets the fallback as any other stranger does.
    let signed = Hello::parse(&read).and_then(|hello| {
        let (secret, user) = users
            .load()
            .iter()
            .find(|(secret, _)| hello.signed_by(secret, now))
            .map(|(secret, user)| (*secret, Arc::clone(user)))?;
        seen.insert(hello.random).then_some((hello, secret, user))
    });
    let Some((hello, secret, user)) = signed else {
        return Ok(Accepted::Other { stream, read });
    };
    stream.write_all(&hello.answer(&secret)?).await?;
    let mut records = Records::new(stream);
    let mut handshake = [0u8; obfs::HANDSHAKE];
    records.read_exact(&mut handshake).await?;
    let client = obfs::accept(&handshake, &secret).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "no obfuscated2 handshake under the user's secret",
        )
    })?;
    let datacenter = obfs::connect(client.tag)?;
    Ok(Accepted::Mtproto {
        relay: Box::new(Relay {
            records,
            pending: datacenter.header.to_vec(),
            from_client: client.read,
            to_client: client.write,
            to_dc: datacenter.write,
            from_dc: datacenter.read,
        }),
        dc: client.dc,
        user,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctr::cipher::StreamCipher;

    const SECRET: [u8; 16] = [0x5a; 16];

    fn users() -> Users {
        let user = Arc::new(User {
            label: Arc::from("alice"),
            named: true,
            access: Access::default(),
        });
        Users::new(Table::from([(SECRET, user)]))
    }

    /// A ClientHello record signed as a Telegram client signs it.
    fn hello(secret: &[u8; 16], now: u64) -> Vec<u8> {
        let mut body = vec![1, 0, 0, 0, 3, 3];
        body.extend_from_slice(&[0; 32]);
        body.push(32);
        body.extend_from_slice(&[9; 32]);
        body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
        let length = (body.len() - 4) as u32;
        body[1..4].copy_from_slice(&length.to_be_bytes()[1..]);
        let mut record = vec![0x16, 3, 1];
        record.extend_from_slice(&(body.len() as u16).to_be_bytes());
        record.extend_from_slice(&body);
        let mut random = faketls::hmac(secret, &[&record]);
        for (byte, time) in random[28..].iter_mut().zip((now as u32).to_le_bytes()) {
            *byte ^= time;
        }
        record[11..43].copy_from_slice(&random);
        record
    }

    async fn record(stream: &mut tokio::io::DuplexStream) -> Vec<u8> {
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).await.unwrap();
        let mut record = header.to_vec();
        record.resize(
            5 + usize::from(u16::from_be_bytes([header[3], header[4]])),
            0,
        );
        stream.read_exact(&mut record[5..]).await.unwrap();
        record
    }

    #[tokio::test]
    async fn relays_between_client_and_datacenter() {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let (handshake_bytes, mut to_server, mut from_server) = obfs::client(&SECRET, [0xdd; 4], 2);
        let now = ours_clock::Clock::default().unix_seconds();
        let hello = hello(&SECRET, now);
        let mut ping = *b"ping";
        to_server.apply_keystream(&mut ping);
        let mut first = vec![0x14, 3, 3, 0, 1, 1, 0x17, 3, 3, 0, 68];
        first.extend_from_slice(&handshake_bytes);
        first.extend_from_slice(&ping);
        client.write_all(&hello).await.unwrap();
        client.write_all(&first).await.unwrap();

        let seen = Seen::new();
        let accepted = handshake(Stream::Boxed(Box::new(server)), &users(), &seen, || now)
            .await
            .unwrap();
        let Accepted::Mtproto {
            mut relay,
            dc,
            user,
        } = accepted
        else {
            panic!("the hello is alice's");
        };
        assert_eq!((dc, &*user.label), (2, "alice"));

        let mut answer = record(&mut client).await;
        assert_eq!(answer[..3], [0x16, 3, 3]);
        answer.extend(record(&mut client).await);
        answer.extend(record(&mut client).await);
        let signed: [u8; 32] = answer[11..43].try_into().unwrap();
        answer[11..43].fill(0);
        assert_eq!(signed, faketls::hmac(&SECRET, &[&hello[11..43], &answer]));

        let mut to_dc = [0u8; 68];
        relay.read_exact(&mut to_dc).await.unwrap();
        let header: [u8; 64] = to_dc[..64].try_into().unwrap();
        let (mut from_proxy, mut to_proxy) = obfs::datacenter_side(&header);
        from_proxy.apply_keystream(&mut to_dc);
        assert_eq!(
            (&to_dc[56..60], &to_dc[64..]),
            (&[0xdd; 4][..], &b"ping"[..])
        );

        let mut pong = *b"pong";
        to_proxy.apply_keystream(&mut pong);
        relay.write_all(&pong).await.unwrap();
        relay.flush().await.unwrap();
        let mut back = record(&mut client).await;
        assert_eq!(back[..5], [0x17, 3, 3, 0, 4]);
        from_server.apply_keystream(&mut back[5..]);
        assert_eq!(&back[5..], b"pong");
    }

    #[tokio::test]
    async fn strangers_and_replays_get_what_they_sent_back() {
        let now = ours_clock::Clock::default().unix_seconds();
        let seen = Seen::new();
        for (secret, case) in [
            ([0x11; 16], "other secret"),
            (SECRET, "first"),
            (SECRET, "replay"),
        ] {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let hello = hello(&secret, now);
            let (handshake_bytes, ..) = obfs::client(&secret, [0xdd; 4], 2);
            client.write_all(&hello).await.unwrap();
            client.write_all(&[0x17, 3, 3, 0, 64]).await.unwrap();
            client.write_all(&handshake_bytes).await.unwrap();
            let accepted = handshake(Stream::Boxed(Box::new(server)), &users(), &seen, || now)
                .await
                .unwrap();
            let read = match accepted {
                Accepted::Other { read, .. } => Some(read),
                Accepted::Mtproto { .. } => None,
            };
            let expected = (case != "first").then_some(hello);
            assert_eq!(read, expected, "{case}");
        }
    }

    #[tokio::test]
    async fn the_hello_is_checked_against_the_instance_clock() {
        let clock = ours_clock::Clock::default();
        let system = clock.unix_seconds();
        clock.set_offset(ours_clock::ClockOffset::from_nanos(3_600_000_000_000));
        for (checked, accepted) in [(clock.unix_seconds(), true), (system, false)] {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            client
                .write_all(&hello(&SECRET, clock.unix_seconds()))
                .await
                .unwrap();
            client.write_all(&[0x17, 3, 3, 0, 64]).await.unwrap();
            let (handshake_bytes, ..) = obfs::client(&SECRET, [0xdd; 4], 2);
            client.write_all(&handshake_bytes).await.unwrap();
            let seen = Seen::new();
            let got = handshake(Stream::Boxed(Box::new(server)), &users(), &seen, || checked)
                .await
                .unwrap();
            assert_eq!(matches!(got, Accepted::Mtproto { .. }), accepted);
        }
    }

    /// A hello is judged by the time it comes, not by the time its connection was opened.
    #[tokio::test]
    async fn a_connection_opened_ahead_does_not_keep_a_hello_good() {
        let time = std::cell::Cell::new(1_700_000_000u64);
        let hello = hello(&SECRET, time.get());
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let (users, seen) = (users(), Seen::new());
        let stream = Stream::Boxed(Box::new(server));
        let mut accepting = Box::pin(handshake(stream, &users, &seen, || time.get()));
        client.write_all(&hello[..20]).await.unwrap();
        let opened = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(accepting.as_mut().poll(cx).is_pending())
        });
        assert!(opened.await);
        time.set(time.get() + 121);
        client.write_all(&hello[20..]).await.unwrap();
        drop(client);
        assert!(matches!(accepting.await.unwrap(), Accepted::Other { .. }));
    }

    #[test]
    fn secrets() {
        let hex = "0123456789abcdef0123456789abcdef";
        let secret = secret_of(hex).unwrap();
        assert_eq!(
            secret_of(&format!("ee{hex}6578616d706c652e636f6d")),
            Some(secret)
        );
        assert_eq!(secret_of(&format!("dd{hex}")), None);
        assert_eq!(secret_of(&hex[1..]), None);
    }
}
