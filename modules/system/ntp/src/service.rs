//! The NTP client sing-box runs from its `ntp` option: one exchange at start, then one every
//! interval, keeping the offset its clock is read with.
//!
//! The exchange is an SNTP request over UDP to one server, sent through the dialer of the
//! configuration so `detour`, `netns`, the mark and the DNS resolve the address as every other
//! connection does. `write_to_system` is only done where sing-box does it, on Linux.

use ours_api::lock;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use crate::NTPOptions;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tracing::{error, info};

use ours_api::adapter::Context;
use ours_api::dial::Dialer;
use ours_api::session::{Destination, Metadata, Network};
use ours_api::stream::PacketConn;
use ours_config::dial::DialerContext;

use super::message::{self, ClockOffset, Message, NtpTime, Response};

/// sing-box's `ntp.TimeLayout`: what it writes the synchronized time as.
pub const TIME_LAYOUT: &str = "%Y-%m-%d %H:%M:%S %z";

/// The server sing-box falls back to, named as an FQDN so it goes through DNS like any other.
pub const DEFAULT_SERVER: &str = "time.apple.com";
pub const DEFAULT_PORT: u16 = 123;
/// sing's `defaultTimeout`: how long one exchange may take.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// sing's `NewService` default interval.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(30 * 60);

/// What the option says, resolved once when the component is built.
#[derive(Clone)]
pub struct Options {
    /// The address to ask, as the configuration named it: a domain goes through DNS.
    pub server: Destination,
    /// Empty for [`DEFAULT_PORT`].
    pub port: u16,
    /// Zero for [`DEFAULT_INTERVAL`].
    pub interval: Duration,
    pub write_to_system: bool,
    /// The dialer of the configuration, with its `detour` and `netns`; `None` in a `direct`
    /// context, where the exchange opens its socket itself.
    pub dialer: Option<Arc<dyn Dialer>>,
}

impl Options {
    /// The options of an `ntp` section, the dialer built from the same section as sing-box builds
    /// its NTP dialer: `detour` goes through the configuration's outbounds like any other.
    pub fn from_options(options: &NTPOptions, cx: &Context<'_>) -> Result<Options, String> {
        let dialer = cx.dialer_of("ntp", &options.dialer)?;
        let port = if options.server.server_port == 0 {
            DEFAULT_PORT
        } else {
            options.server.server_port
        };
        let server = if options.server.server.is_empty() {
            Destination::Domain(DEFAULT_SERVER.into(), port)
        } else {
            match options.server.server.parse::<std::net::IpAddr>() {
                Ok(ip) => Destination::Socket(SocketAddr::new(ip, port)),
                Err(_) => Destination::Domain(options.server.server.as_str().into(), port),
            }
        };
        let interval = nanos(options.interval.as_nanos());
        Ok(Options {
            server,
            port,
            interval: if interval.is_zero() {
                DEFAULT_INTERVAL
            } else {
                interval
            },
            write_to_system: options.write_to_system,
            dialer: Some(dialer),
        })
    }

    /// Where to ask, and the `Metadata` the dialer resolves and routes it by.
    fn destination(&self) -> (Destination, Metadata) {
        let port = if self.port == 0 {
            DEFAULT_PORT
        } else {
            self.port
        };
        let destination = match &self.server {
            Destination::Socket(address) => {
                Destination::Socket(SocketAddr::new(address.ip(), port))
            }
            Destination::Domain(domain, _) => Destination::Domain(Arc::clone(domain), port),
        };
        let metadata = Metadata::new(
            "ntp".into(),
            "ntp",
            Network::Udp,
            "127.0.0.1:0".parse().expect("a literal address"),
            destination.clone(),
        );
        (destination, metadata)
    }
}

fn nanos(nanos: i64) -> Duration {
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(0))
}

/// The offset of the local clock from the server's, shared by whoever reads time.
#[derive(Default)]
pub struct Clock {
    offset: Mutex<ClockOffset>,
    /// The instance's time, which TLS and the protocols read.
    shared: ours_clock::Clock,
}

impl Clock {
    /// A clock of its own, outside an instance.
    pub fn new() -> Arc<Clock> {
        Arc::new(Clock::default())
    }

    /// A clock that also moves `shared`.
    pub fn of(shared: ours_clock::Clock) -> Arc<Clock> {
        Arc::new(Clock {
            offset: Mutex::default(),
            shared,
        })
    }

    pub fn offset(&self) -> ClockOffset {
        *lock(&self.offset)
    }

    /// Also the offset of the instance's time.
    fn set(&self, offset: ClockOffset) {
        *lock(&self.offset) = offset;
        self.shared.set_offset(offset);
    }

    /// The local time moved by the last offset: sing's `TimeFunc`.
    #[expect(
        clippy::disallowed_methods,
        reason = "measures the host's clock against the servers'"
    )]
    pub fn now(&self) -> SystemTime {
        self.offset().apply(SystemTime::now())
    }
}

/// The running service: the clock it keeps and the task that keeps it.
pub struct Service {
    clock: Arc<Clock>,
    task: JoinHandle<()>,
}

impl Service {
    /// Starts the first exchange, then one every interval, on the current tokio runtime; a failed
    /// exchange is logged and the next one comes at the next tick, as sing's service does.
    pub fn start(options: Arc<Options>, clock: Arc<Clock>) -> Service {
        let service_clock = Arc::clone(&clock);
        let task = ours_api::task::spawn(async move {
            let mut ticker = tokio::time::interval(options.interval.max(Duration::from_millis(1)));
            // A slow server must not make the next exchange fire at once to catch up.
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                update(&service_clock, &options).await;
                ticker.tick().await;
            }
        });
        Service { clock, task }
    }

    pub fn clock(&self) -> &Arc<Clock> {
        &self.clock
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// One exchange, then the offset and, if asked, the system clock. Every failure is logged, as the
/// component has no other way to say anything; none ends the service.
pub async fn update(clock: &Clock, options: &Options) {
    match exchange(options).await {
        Ok(response) => match response.validate() {
            Ok(()) => {
                clock.set(response.clock_offset);
                info!("updated time: {}", format_time(clock.now()));
                if options.write_to_system {
                    match set_system_time(clock.now()) {
                        // The system clock carries the offset now; applying it again would
                        // move the time twice.
                        Ok(()) => clock.set(ClockOffset::default()),
                        Err(error) => error!("write time to system: {error}"),
                    }
                }
            }
            Err(error) => error!("update time: {error}"),
        },
        Err(error) => error!("update time: {error}"),
    }
}

/// Asks the server once and parses what it says. The local send and receive instants are read
/// around the datagram, so the offset includes the network delay within its accuracy.
#[expect(
    clippy::disallowed_methods,
    reason = "measures the host's clock against the servers'"
)]
pub async fn exchange(options: &Options) -> Result<Response, String> {
    let (destination, metadata) = options.destination();
    let sent = SystemTime::now();
    let request = Message::request(NtpTime::from_time(sent).0);
    let received = match &options.dialer {
        Some(dialer) => exchange_through(&**dialer, &metadata, &request).await,
        None => exchange_direct(&destination, &request).await,
    }?;
    let response = Message::decode(&received).map_err(|error| error.to_string())?;
    message::answers(&request, &response).map_err(|error| error.to_string())?;
    Ok(message::exchange(&response, sent, SystemTime::now()))
}

/// The exchange through the configuration's dialer: a packet flow to the server, one datagram each
/// way. Opening the flow is bounded by the same timeout as the exchange, so a detour that hangs
/// does not outlive the tick.
async fn exchange_through(
    dialer: &dyn Dialer,
    metadata: &Metadata,
    request: &Message,
) -> Result<Vec<u8>, String> {
    let flow = tokio::time::timeout(DEFAULT_TIMEOUT, dialer.packet(metadata))
        .await
        .map_err(|_| "exchange NTP: timed out".to_string())?
        .map_err(|error| format!("exchange NTP: {error}"))?;
    send_and_receive(flow, metadata, request).await
}

async fn send_and_receive(
    mut flow: Box<dyn PacketConn>,
    metadata: &Metadata,
    request: &Message,
) -> Result<Vec<u8>, String> {
    use std::future::poll_fn;
    let deadline = tokio::time::Instant::now() + DEFAULT_TIMEOUT;
    poll_fn(|cx| flow.poll_send_ready(cx))
        .await
        .map_err(|error| error.to_string())?;
    flow.send(sendable(request), &metadata.destination)
        .map_err(|error| error.to_string())?;
    let (response, _) = tokio::time::timeout_at(deadline, poll_fn(|cx| flow.poll_recv(cx)))
        .await
        .map_err(|_| "exchange NTP: timed out".to_string())?
        .map_err(|error| error.to_string())?;
    Ok(response.to_vec())
}

/// A datagram carrying the request.
fn sendable(request: &Message) -> ours_bufpool::Buf {
    let mut packet = ours_bufpool::packet_buf(48);
    let _ = packet.extend_from_slice(&request.encode());
    packet
}

/// The exchange without a dialer: a connected UDP socket, as sing's `Exchange` with the system
/// dialer.
async fn exchange_direct(destination: &Destination, request: &Message) -> Result<Vec<u8>, String> {
    let address = match destination {
        Destination::Socket(address) => *address,
        Destination::Domain(domain, _) => {
            let mut resolved = tokio::net::lookup_host((&**domain, destination.port()))
                .await
                .map_err(|error| format!("lookup {domain}: {error}"))?;
            resolved
                .next()
                .ok_or_else(|| format!("lookup {domain}: no addresses"))?
        }
    };
    let socket = UdpSocket::bind(("0.0.0.0", 0))
        .await
        .map_err(|error| error.to_string())?;
    socket
        .connect(address)
        .await
        .map_err(|error| error.to_string())?;
    socket
        .send(&request.encode())
        .await
        .map_err(|error| error.to_string())?;
    let mut buffer = [0; 48];
    let length = tokio::time::timeout(DEFAULT_TIMEOUT, socket.recv(&mut buffer))
        .await
        .map_err(|_| "exchange NTP: timed out".to_string())?
        .map_err(|error| error.to_string())?;
    Ok(buffer[..length].to_vec())
}

/// Sets the system clock to `time`, as sing's `SetSystemTime` on Linux (and macOS, which this
/// runtime does not build for).
#[cfg(target_os = "linux")]
pub fn set_system_time(time: SystemTime) -> io::Result<()> {
    let since = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| io::Error::other("time before the epoch"))?;
    #[allow(
        clippy::unnecessary_fallible_conversions,
        reason = "tv_nsec is i32 on 32-bit MIPS"
    )]
    let timespec = rustix::time::Timespec {
        tv_sec: since.as_secs() as i64,
        tv_nsec: since
            .subsec_nanos()
            .try_into()
            .expect("nanoseconds of a second fit"),
    };
    rustix::time::clock_settime(rustix::time::ClockId::Realtime, timespec).map_err(io::Error::from)
}

/// Elsewhere there is nothing to write to, as sing's stub says.
#[cfg(not(target_os = "linux"))]
pub fn set_system_time(_time: SystemTime) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "setting the system time is not supported here",
    ))
}

/// sing-box writes `2006-01-02 15:04:05 -0700`; this is that layout.
fn format_time(time: SystemTime) -> String {
    let secs = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|since| since.as_secs() as i64)
        .unwrap_or(0);
    let (days, seconds) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (year, month, day) = ours_clock::civil_from_days(days);
    let (hour, minute, second) = (seconds / 3600, seconds % 3600 / 60, seconds % 60);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} +0000")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// The services the section is built with: the certificate store and the dialers.
    fn services_for(certificates: &Arc<ours_mod_tls::Certificates>) -> ours_api::Services {
        let mut services = ours_api::Services::of(Arc::clone(certificates));
        ours_config::dial::publish(&mut services, Arc::new(ours_mod_dial::Factory));
        services
    }

    /// A server that answers as sing's reference does: the request's transmit time back as the
    /// origin, its own receive and transmit moved by `skew`, which may be negative.
    async fn mock_server(skew: i64) -> SocketAddr {
        answering(skew, |_| ()).await
    }

    /// The same, `change` applied to each response.
    #[expect(
        clippy::disallowed_methods,
        reason = "measures the host's clock against the servers'"
    )]
    async fn answering(skew: i64, change: fn(&mut Message)) -> SocketAddr {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        ours_api::task::spawn(async move {
            let mut buffer = [0; 48];
            while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
                let request = Message::decode(&buffer[..length]).unwrap();
                let now = if skew >= 0 {
                    SystemTime::now() + Duration::from_secs(skew.unsigned_abs())
                } else {
                    SystemTime::now() - Duration::from_secs(skew.unsigned_abs())
                };
                let mut response = Message {
                    li_vn_mode: 0x24,
                    stratum: 1,
                    precision: -20,
                    ..Message::default()
                };
                response.origin = request.transmit;
                response.reference = NtpTime::from_time(now - Duration::from_secs(60)).0;
                response.receive = NtpTime::from_time(now).0;
                response.transmit = NtpTime::from_time(now).0;
                change(&mut response);
                let _ = socket.send_to(&response.encode(), from).await;
            }
        });
        address
    }

    fn options_for(address: SocketAddr) -> Options {
        Options {
            server: Destination::Socket(address),
            port: address.port(),
            interval: DEFAULT_INTERVAL,
            write_to_system: false,
            dialer: None,
        }
    }

    #[tokio::test]
    async fn an_exchange_reads_the_server_offset() {
        let address = mock_server(90).await;
        let response = exchange(&options_for(address)).await.unwrap();
        response.validate().unwrap();
        let offset = response.clock_offset.as_nanos();
        assert!(
            (89_000_000_000..=91_000_000_000).contains(&offset),
            "offset {offset}ns is about 90s"
        );
    }

    #[tokio::test]
    async fn an_exchange_through_a_dialer_reads_the_server_offset() {
        let address = mock_server(-45).await;
        // The dialer the instance builds: its detour resolves through the table it installs.
        let dialer =
            ours_mod_dial::Dialer::new("ntp", ours_config::dial::DialOptions::default(), None);
        dialer.set_table(&ours_api::DialTable::new());
        let mut options = options_for(address);
        options.dialer = Some(Arc::new(dialer) as Arc<dyn Dialer>);
        let response = exchange(&options).await.unwrap();
        response.validate().unwrap();
        let offset = response.clock_offset.as_nanos();
        assert!(
            (-46_000_000_000..=-44_000_000_000).contains(&offset),
            "offset {offset}ns is about -45s"
        );
    }

    #[tokio::test]
    async fn a_server_that_does_not_answer_times_out() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        // The exchange gives up at DEFAULT_TIMEOUT; the mock server never answers.
        let started = std::time::Instant::now();
        let error = exchange(&options_for(address)).await.unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        assert!(
            started.elapsed() >= DEFAULT_TIMEOUT,
            "the exchange waits its full timeout"
        );
        assert!(
            started.elapsed() < DEFAULT_TIMEOUT * 2,
            "and not much longer"
        );
    }

    #[tokio::test]
    #[expect(
        clippy::disallowed_methods,
        reason = "measures the host's clock against the servers'"
    )]
    async fn the_service_applies_the_offset_its_server_reports() {
        let address = mock_server(90).await;
        let service = Service::start(Arc::new(options_for(address)), Clock::new());
        let clock = Arc::clone(service.clock());
        for _ in 0..200 {
            if clock.offset().as_nanos() != 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let offset = clock.offset().as_nanos();
        assert!(
            (89_000_000_000..=91_000_000_000).contains(&offset),
            "offset {offset}ns is about 90s"
        );
        let moved = clock.now();
        let local = SystemTime::now();
        assert!(moved.duration_since(local).unwrap_or_default() > Duration::from_secs(80));
    }

    /// A reply to nothing this client asked, or of a server that has no time to give, moves no
    /// clock: anybody who guesses the port may send one.
    #[tokio::test]
    async fn a_reply_that_is_no_answer_leaves_the_clock() {
        let clock = Clock::new();
        update(&clock, &options_for(mock_server(90).await)).await;
        let kept = clock.offset();
        assert!(kept.as_nanos() > 0);
        type Change = (&'static str, fn(&mut Message));
        let changes: [Change; 5] = [
            ("another request's origin", |reply| reply.origin ^= 1),
            ("no origin", |reply| reply.origin = 0),
            ("a client's mode", |reply| reply.li_vn_mode = 0x23),
            ("a kiss of death", |reply| reply.stratum = 0),
            ("no transmit time", |reply| reply.transmit = 0),
        ];
        for (what, change) in changes {
            update(&clock, &options_for(answering(3600, change).await)).await;
            assert_eq!(clock.offset(), kept, "{what}");
        }
    }

    #[test]
    fn the_options_read_the_section() {
        let mut section = NTPOptions {
            enabled: true,
            ..Default::default()
        };
        section.server.server = "time.example".to_string();
        section.server.server_port = 1234;
        section.interval = ours_codec::types::Duration::from_secs(90);
        let dns = ours_api::dns::DnsCell::new();
        let certificates = ours_mod_tls::Certificates::new(None).unwrap();
        let cx = Context {
            default_mark: 0,
            dns: &dns,
            host: None,
            services: &services_for(&certificates),
        };
        let options = Options::from_options(&section, &cx).unwrap();
        assert_eq!(
            options.server,
            Destination::Domain("time.example".into(), 1234)
        );
        assert_eq!(options.interval, Duration::from_secs(90));
        assert!(
            options.dialer.is_some(),
            "the exchange goes through the configuration's dialer"
        );
    }

    #[test]
    fn the_defaults_are_sing_boxes() {
        let dns = ours_api::dns::DnsCell::new();
        let certificates = ours_mod_tls::Certificates::new(None).unwrap();
        let cx = Context {
            default_mark: 0,
            dns: &dns,
            host: None,
            services: &services_for(&certificates),
        };
        let options = Options::from_options(&NTPOptions::default(), &cx).unwrap();
        assert_eq!(
            options.server,
            Destination::Domain(DEFAULT_SERVER.into(), DEFAULT_PORT)
        );
        assert_eq!(options.interval, DEFAULT_INTERVAL);
        let (destination, metadata) = options.destination();
        assert_eq!(destination, options.server);
        assert_eq!(metadata.destination, destination);
        assert_eq!(metadata.network, Network::Udp);
    }

    #[test]
    fn a_server_named_by_address_is_not_resolved() {
        let options = Options {
            server: Destination::Socket("192.0.2.1:1".parse().unwrap()),
            port: 1234,
            interval: DEFAULT_INTERVAL,
            write_to_system: false,
            dialer: None,
        };
        let (destination, _) = options.destination();
        assert_eq!(
            destination,
            Destination::Socket("192.0.2.1:1234".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn a_write_to_system_that_the_process_may_not_do_is_only_logged() {
        // Setting the clock needs a privilege this test does not ask for; the sync itself must
        // still take the server's time and the failure must not end the service.
        let address = mock_server(30).await;
        let clock = Clock::new();
        let mut options = options_for(address);
        options.write_to_system = true;
        update(&clock, &options).await;
        // The exchange estimates an offset from four real timestamps. A tiny
        // negative timing error must not truncate 29.999... seconds to 29.
        let offset = clock.offset().as_nanos();
        assert!(
            (29_000_000_000..=31_000_000_000).contains(&offset),
            "offset {offset}ns is about 30s"
        );
    }

    #[test]
    fn the_logged_time_reads_as_a_date() {
        assert_eq!(
            format_time(SystemTime::UNIX_EPOCH),
            "1970-01-01 00:00:00 +0000"
        );
        assert_eq!(
            format_time(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            "2023-11-14 22:13:20 +0000"
        );
    }
}
