//! What is known about a connection: where it came in, where it came from and where it goes.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ours_wire::addr::{self, Address, Host, Variant, text};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::access::Access;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub fn name(self) -> &'static str {
        match self {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        }
    }

    /// The error of an outbound configured without this network.
    pub fn unsupported(self) -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported network: {}", self.name()),
        )
    }
}

/// An address a connection or a packet goes to.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Destination {
    Socket(SocketAddr),
    Domain(Arc<str>, u16),
}

impl Destination {
    pub fn port(&self) -> u16 {
        match self {
            Destination::Socket(addr) => addr.port(),
            Destination::Domain(_, port) => *port,
        }
    }

    /// The destination as the codecs of `ours_wire` borrow it.
    pub fn address(&self) -> Address<'_> {
        match self {
            Destination::Socket(socket) => Address {
                host: Host::Ip(socket.ip()),
                port: socket.port(),
            },
            Destination::Domain(name, port) => Address {
                host: Host::Domain(name),
                port: *port,
            },
        }
    }

    /// The destination a host written as text names, at `port`.
    pub fn from_host(host: &str, port: u16) -> Destination {
        Destination::from(Address {
            host: text::host(host),
            port,
        })
    }

    /// The destination at the start of `data` in `variant`'s layout and how many bytes it took;
    /// `Ok(None)` while `data` ends before it does.
    pub fn read(
        variant: Variant,
        data: &[u8],
    ) -> Result<Option<(Destination, usize)>, addr::Error> {
        let found = variant.read(data)?;
        Ok(found.map(|(address, used)| (Destination::from(address), used)))
    }

    /// As [`Destination::read`], with the layout's "no address" read as `None`.
    pub fn read_optional(
        variant: Variant,
        data: &[u8],
    ) -> Result<Option<(Option<Destination>, usize)>, addr::Error> {
        let found = variant.read_optional(data)?;
        Ok(found.map(|(address, used)| (address.map(Destination::from), used)))
    }

    /// Appends the destination in `variant`'s layout; a domain longer than its length byte is
    /// refused and nothing is written.
    pub fn write(&self, variant: Variant, out: &mut Vec<u8>) -> Result<(), addr::Error> {
        variant.write(&self.address(), out)
    }

    /// As [`Destination::write`], with `None` written as the layout's "no address".
    pub fn write_optional(
        destination: Option<&Destination>,
        variant: Variant,
        out: &mut Vec<u8>,
    ) -> Result<(), addr::Error> {
        variant.write_optional(destination.map(Destination::address).as_ref(), out)
    }

    /// The bytes [`Destination::write`] appends.
    pub fn written_len(&self, variant: Variant) -> usize {
        variant.written_len(&self.address())
    }

    /// The bytes [`Destination::write_optional`] appends.
    pub fn written_len_optional(destination: Option<&Destination>, variant: Variant) -> usize {
        variant.written_len_optional(destination.map(Destination::address).as_ref())
    }

    /// Reads a destination in `variant`'s layout off `stream` and nothing after it: the bytes up to
    /// the type byte and the byte after it (the type byte alone where the layout has a lone "no
    /// address"), a domain's length if it is still missing, then the rest. `error` says what a
    /// malformed address is to the protocol.
    pub async fn read_from<S: AsyncRead + Unpin>(
        variant: Variant,
        stream: &mut S,
        error: impl Fn(addr::Error) -> io::Error,
    ) -> io::Result<Destination> {
        let (destination, kind) = Destination::read_head(variant, stream, &error).await?;
        destination.ok_or_else(|| error(addr::Error::UnknownType(kind)))
    }

    /// As [`Destination::read_from`], with the layout's "no address" read as `None`.
    pub async fn read_optional_from<S: AsyncRead + Unpin>(
        variant: Variant,
        stream: &mut S,
        error: impl Fn(addr::Error) -> io::Error,
    ) -> io::Result<Option<Destination>> {
        Ok(Destination::read_head(variant, stream, &error).await?.0)
    }

    async fn read_head<S: AsyncRead + Unpin>(
        variant: Variant,
        stream: &mut S,
        error: &impl Fn(addr::Error) -> io::Error,
    ) -> io::Result<(Option<Destination>, u8)> {
        let mut head = [0u8; 2 + 1 + 1 + addr::MAX_DOMAIN + 2];
        let type_at = if variant.layout.port_first { 2 } else { 0 };
        let mut have = type_at + 1 + usize::from(variant.layout.none.is_none());
        stream.read_exact(&mut head[..have]).await?;
        let size = loop {
            match variant.size(&head[..have]).map_err(error)? {
                Some(size) => break size,
                None => {
                    stream.read_exact(&mut head[have..have + 1]).await?;
                    have += 1;
                }
            }
        };
        if size > have {
            stream.read_exact(&mut head[have..size]).await?;
        }
        let (destination, _) = Destination::read_optional(variant, &head[..size])
            .map_err(error)?
            .expect("the whole address was read");
        Ok((destination, head[type_at]))
    }
}

impl From<Address<'_>> for Destination {
    fn from(address: Address<'_>) -> Self {
        match address.host {
            Host::Ip(ip) => Destination::Socket(SocketAddr::new(ip, address.port)),
            Host::Domain(name) => Destination::Domain(Arc::from(name), address.port),
        }
    }
}

impl From<SocketAddr> for Destination {
    fn from(addr: SocketAddr) -> Self {
        Destination::Socket(addr)
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Destination::Socket(addr) => addr.fmt(f),
            Destination::Domain(domain, port) => write!(f, "{domain}:{port}"),
        }
    }
}

/// An IPv4 address mapped into IPv6, as a dual-stack socket reports it, back as IPv4.
pub fn unmap(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(v4.into(), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// An address a `route-options` override sends connections to, kept in [`Metadata`] so every
/// outbound and the tracker can tell it from the destination the inbound saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Override {
    Ip(IpAddr),
    Domain(Arc<str>),
}

impl fmt::Display for Override {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Override::Ip(ip) => ip.fmt(f),
            Override::Domain(domain) => domain.fmt(f),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Metadata {
    /// Unique within the process; ties the log lines of one connection together.
    pub id: usize,
    pub inbound: Arc<str>,
    pub inbound_type: &'static str,
    pub network: Network,
    pub source: SocketAddr,
    /// Connect a direct UDP socket to the flow destination (kernel peer filtering).
    pub udp_connect: bool,
    /// Preserve resolved IPs in UDP replies instead of translating them to a domain.
    pub udp_disable_domain_unmapping: bool,
    /// The inbound wants the dispatcher to answer this DNS flow before evaluating rules.
    pub hijack_dns: bool,
    /// Where the connection goes; a `route-options` override replaces it.
    pub destination: Destination,
    /// The address a `route-options` action overrode the destination with; also reflected in
    /// [`Metadata::destination`], which routing and the tracker read.
    pub override_address: Option<Override>,
    /// The port a `route-options` action overrode the destination with.
    pub override_port: Option<u16>,
    /// `network_strategy`, `network_type`, `fallback_network_type` and `fallback_delay` a
    /// `route-options` action set for this connection; the dialer chooses interfaces with them.
    /// Boxed: most connections set none, and metadata is cloned on every dial.
    network_options: Option<Box<crate::network::NetworkOptions>>,
    /// Boxed: most connections learn nothing, and metadata lives as long as its connection.
    learned: Option<Box<Learned>>,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Metadata>() == 152);

/// What routing learned about a connection beyond what its inbound saw. The rules match on it,
/// and a reload matches on it again.
#[derive(Clone, Debug, Default)]
pub struct Learned {
    /// The destination the inbound saw, kept once an override replaces it.
    pub original_destination: Option<Destination>,
    pub protocol: Option<&'static str>,
    pub domain: Option<Arc<str>>,
    pub client: Option<Arc<str>>,
    /// The destination domain's addresses, once a `resolve` action looked them up.
    pub resolved: Vec<IpAddr>,
    /// The fake address the connection went to, taken for the domain it stands for.
    pub fake: Option<SocketAddr>,
    /// The real address whose domain `reverse_mapping` supplied; a sniffed domain may replace it.
    pub reverse: Option<IpAddr>,
    /// The user the inbound authenticated, by name.
    pub user: Option<Arc<str>>,
    /// What the user's connections live by; set for a user without a name too.
    pub access: Option<Access>,
    /// The process that opened the connection, when routing found it (`find_process`).
    pub process: Option<Arc<Process>>,
    /// The MAC the source address is known by, when routing found it (`find_neighbor`).
    pub source_mac: Option<[u8; 6]>,
    /// The hostname the source address is known by, when routing found it.
    pub source_hostname: Option<Arc<str>>,
    /// The type of the default interface, for `network_type`.
    pub network_type: Option<crate::options::InterfaceType>,
}

/// The process behind a connection: the uid the kernel reports for its socket, the user that uid
/// names and the executables holding the socket.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Process {
    pub uid: u32,
    pub user: Option<String>,
    pub paths: Vec<String>,
}

static NOTHING_LEARNED: Learned = Learned {
    original_destination: None,
    protocol: None,
    domain: None,
    client: None,
    resolved: Vec::new(),
    fake: None,
    reverse: None,
    user: None,
    access: None,
    process: None,
    source_mac: None,
    source_hostname: None,
    network_type: None,
};

impl Metadata {
    pub fn new(
        inbound: Arc<str>,
        inbound_type: &'static str,
        network: Network,
        source: SocketAddr,
        destination: Destination,
    ) -> Self {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(1);
        // Rules would read `::ffff:a.b.c.d` as IPv6 while the dialer connects to a.b.c.d;
        // sing-box unwraps every inbound's destination the same way.
        let destination = match destination {
            Destination::Socket(addr) => Destination::Socket(unmap(addr)),
            domain => domain,
        };
        Metadata {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            inbound,
            inbound_type,
            network,
            source,
            udp_connect: false,
            udp_disable_domain_unmapping: false,
            hijack_dns: false,
            destination,
            override_address: None,
            override_port: None,
            network_options: None,
            learned: None,
        }
    }

    /// The network options this connection's routing set; the dialer's apply where none did.
    pub fn network_options(&self) -> &crate::network::NetworkOptions {
        static NOTHING: crate::network::NetworkOptions = crate::network::NetworkOptions {
            strategy: None,
            network_type: Vec::new(),
            fallback_network_type: Vec::new(),
            fallback_delay: None,
        };
        self.network_options.as_deref().unwrap_or(&NOTHING)
    }

    pub fn set_network_options(&mut self, options: crate::network::NetworkOptions) {
        self.network_options = Some(Box::new(options));
    }

    pub fn learned(&self) -> &Learned {
        self.learned.as_deref().unwrap_or(&NOTHING_LEARNED)
    }

    pub fn learn(&mut self) -> &mut Learned {
        self.learned.get_or_insert_with(Box::default)
    }

    /// The metadata of the connection an outbound makes to its own server for this one. The
    /// server's name is not the destination's: the addresses a `resolve` action found are for
    /// the destination and must not be taken for the server's.
    pub fn to_server(&self, network: Network, server: &Destination) -> Metadata {
        let mut to_server = self.clone();
        to_server.network = network;
        to_server.destination = server.clone();
        if !to_server.learned().resolved.is_empty() {
            to_server.learn().resolved.clear();
        }
        to_server
    }

    pub fn protocol(&self) -> Option<&'static str> {
        self.learned().protocol
    }

    pub fn domain(&self) -> Option<&str> {
        self.learned().domain.as_deref()
    }

    pub fn client(&self) -> Option<&str> {
        self.learned().client.as_deref()
    }

    pub fn user(&self) -> Option<&str> {
        self.learned().user.as_deref()
    }

    /// The user the inbound authenticated: the name, if there is one, and the user's access.
    pub fn set_user(&mut self, name: Option<Arc<str>>, access: Access) {
        let learned = self.learn();
        learned.user = name;
        learned.access = Some(access);
    }

    /// The destination before any override: what routing starts from.
    pub fn inbound_destination(&self) -> &Destination {
        self.learned()
            .original_destination
            .as_ref()
            .unwrap_or(&self.destination)
    }

    /// Goes back to the destination the inbound saw, for routing to start over; the overrides go
    /// with it, so a second walk applies them again rather than stacking on top.
    pub fn restore_destination(&mut self) {
        self.override_address = None;
        self.override_port = None;
        self.network_options = None;
        if let Some(original) = self
            .learned
            .as_mut()
            .and_then(|learned| learned.original_destination.take())
        {
            self.destination = original;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod harness {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../libs/wire/tests/vectors/harness.rs"
        ));
    }

    use harness::{Decoded, Target};

    fn invalid(error: addr::Error) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, error.to_string())
    }

    fn ready<T>(future: impl Future<Output = T>) -> T {
        let future = std::pin::pin!(future);
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let std::task::Poll::Ready(result) = future.poll(&mut context) else {
            panic!("a slice is always ready");
        };
        result
    }

    fn decoded(result: io::Result<Option<Destination>>, used: usize) -> Decoded {
        let target = |host, port| Decoded::Done(Target { host, port }, used);
        match result {
            Ok(Some(Destination::Socket(socket))) => {
                target(harness::Host::Ip(socket.ip()), socket.port())
            }
            Ok(Some(Destination::Domain(name, port))) => {
                target(harness::Host::Domain(name.as_bytes().to_vec()), port)
            }
            Ok(None) => target(harness::Host::None, 0),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Decoded::Incomplete,
            Err(error) => Decoded::Invalid(match error.to_string().as_str() {
                "empty domain" => "empty",
                "domain is not UTF-8" => "utf8",
                message if message.starts_with("unknown address type: ") => "unknown",
                message => panic!("unexpected error: {message}"),
            }),
        }
    }

    /// A SOCKS-layout reader takes two bytes, learns the size, then takes the rest.
    #[test]
    fn a_stream_gives_up_no_more_than_the_address() {
        harness::check(
            "socksaddr-stream.txt",
            Some(&|data| {
                let mut stream = data;
                let result = ready(Destination::read_from(Variant::SING, &mut stream, invalid));
                decoded(result.map(Some), data.len() - stream.len())
            }),
            None,
        );
    }

    /// Every layout's reader stops where the address does, whatever follows it.
    #[test]
    fn a_stream_reads_every_layout_to_its_end() {
        let socket = Destination::Socket("192.0.2.7:443".parse().unwrap());
        let domain = Destination::Domain(Arc::from("example.com"), 80);
        for variant in [Variant::SING, Variant::VMESS, Variant::TUIC] {
            for destination in [Some(&socket), Some(&domain), None] {
                if destination.is_none() && variant.layout.none.is_none() {
                    continue;
                }
                let mut data = Vec::new();
                Destination::write_optional(destination, variant, &mut data).unwrap();
                let used = data.len();
                data.extend_from_slice(b"after");
                let mut stream = &data[..];
                let result = ready(Destination::read_optional_from(
                    variant,
                    &mut stream,
                    invalid,
                ));
                assert_eq!(
                    (result.unwrap(), stream),
                    (destination.cloned(), &b"after"[..]),
                    "{variant:?} {destination:?} ({used} bytes)"
                );
            }
        }
        let mut stream = &[0xffu8][..];
        let error = ready(Destination::read_from(Variant::TUIC, &mut stream, invalid));
        assert_eq!(error.unwrap_err().to_string(), "unknown address type: 255");
    }

    #[test]
    fn to_server_replaces_the_destination_and_forgets_its_addresses() {
        let mut metadata = Metadata::new(
            Arc::from("in"),
            "mixed",
            Network::Tcp,
            ([192, 0, 2, 1], 1000).into(),
            Destination::Domain(Arc::from("target.example"), 80),
        );
        metadata.learn().resolved.push([198, 51, 100, 7].into());
        metadata.learn().domain = Some(Arc::from("target.example"));
        let server = Destination::Domain(Arc::from("proxy.example"), 443);

        let to_server = metadata.to_server(Network::Udp, &server);

        assert_eq!(to_server.network, Network::Udp);
        assert_eq!(to_server.destination, server);
        assert!(to_server.learned().resolved.is_empty());
        assert_eq!(
            to_server.learned().domain.as_deref(),
            Some("target.example")
        );
        assert_eq!(to_server.id, metadata.id);
        assert_eq!(metadata.network, Network::Tcp);
        assert_eq!(metadata.learned().resolved.len(), 1);
    }

    #[test]
    fn to_server_leaves_unlearned_metadata_unlearned() {
        let metadata = Metadata::new(
            Arc::from("in"),
            "mixed",
            Network::Tcp,
            ([192, 0, 2, 1], 1000).into(),
            Destination::Domain(Arc::from("target.example"), 80),
        );
        let server = Destination::Socket(([203, 0, 113, 5], 443).into());

        let to_server = metadata.to_server(Network::Tcp, &server);

        assert_eq!(to_server.destination, server);
        assert!(to_server.learned.is_none());
    }

    #[test]
    fn errors_say_what_is_wrong() {
        let message = |data: &[u8]| Destination::read(Variant::SING, data).unwrap_err();
        assert_eq!(message(&[9]).to_string(), "unknown address type: 9");
        assert_eq!(message(&[3, 0, 0, 80]).to_string(), "empty domain");
        assert_eq!(
            message(&[3, 1, 0xff, 0, 80]).to_string(),
            "domain is not UTF-8"
        );
        let long = Destination::Domain(Arc::from("a".repeat(256)), 1);
        let error = io::Error::from(long.write(Variant::SING, &mut Vec::new()).unwrap_err());
        assert_eq!(
            (error.kind(), error.to_string().as_str()),
            (io::ErrorKind::InvalidInput, "domain too long")
        );
        let error = io::Error::from(message(&[9]));
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
