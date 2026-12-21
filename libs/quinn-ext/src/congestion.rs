//! Congestion control a protocol can switch to a fixed rate once the peers have agreed on one:
//! Hysteria's Brutal (`hysteria/congestion/brutal.go`), over a controller of quinn's until then;
//! and a bound on what quinn's BBR keeps in flight once it loses much.

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use ours_atomic64::AtomicU64;
use quinn::congestion::{Controller, ControllerFactory};
use quinn_proto::RttEstimator;
use tracing::debug;

const SLOTS: usize = 5;
const MIN_SAMPLES: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
/// The window before a round trip was measured.
const INITIAL_WINDOW: u64 = 10240;
/// Seconds between two reports of the ack rate.
const DEBUG_INTERVAL: u64 = 2;

#[derive(Clone, Copy, Default)]
struct Slot {
    second: u64,
    acked: u64,
    lost: u64,
}

/// A controller that follows `inner` until a rate is set, and from then on holds that rate
/// whatever is lost, only raising it by the share of packets that do not arrive.
pub struct Switch {
    /// Bytes per second; 0 leaves `inner` in charge. Shared with every clone, which is how a
    /// connection's controller is reached from outside.
    rate: Arc<AtomicU64>,
    inner: Box<dyn Controller>,
    started: Instant,
    slots: [Slot; SLOTS],
    ack_rate: f64,
    rtt: Duration,
    mtu: u64,
    /// What reports of the ack rate begin with, when they are wanted (`brutal_debug`).
    debug: Option<Arc<str>>,
    reported: Option<u64>,
}

impl Switch {
    fn count(&mut self, now: Instant, acked: u64, lost: u64) {
        let second = now.saturating_duration_since(self.started).as_secs();
        let slot = &mut self.slots[second as usize % SLOTS];
        if slot.second != second {
            *slot = Slot {
                second,
                acked: 0,
                lost: 0,
            };
        }
        slot.acked += acked;
        slot.lost += lost;
        let (acked, lost) = self
            .slots
            .iter()
            .filter(|slot| slot.second + SLOTS as u64 >= second)
            .fold((0, 0), |(acked, lost), slot| {
                (acked + slot.acked, lost + slot.lost)
            });
        let total = acked + lost;
        let rate = acked as f64 / total.max(1) as f64;
        self.ack_rate = if total < MIN_SAMPLES {
            1.0
        } else {
            rate.max(MIN_ACK_RATE)
        };
        if let Some(label) = self.reporting(second) {
            let rtt = self.rtt.as_millis();
            match total {
                total if total < MIN_SAMPLES => debug!(
                    "{label}: [brutal] Not enough samples (total={total}, ack={acked}, loss={lost}, rtt={rtt})"
                ),
                total if rate < MIN_ACK_RATE => debug!(
                    "{label}: [brutal] ACK rate too low: {rate:.2}, clamped to {MIN_ACK_RATE:.2} (total={total}, ack={acked}, loss={lost}, rtt={rtt})"
                ),
                total => debug!(
                    "{label}: [brutal] ACK rate: {rate:.2} (total={total}, ack={acked}, loss={lost}, rtt={rtt})"
                ),
            }
        }
    }

    /// The label to report under, if a report is due: only while a rate holds, as the reference
    /// reports from its Brutal sender alone.
    fn reporting(&mut self, second: u64) -> Option<Arc<str>> {
        let label = self
            .debug
            .as_ref()
            .filter(|_| self.rate.load(Ordering::Relaxed) > 0)?;
        if self
            .reported
            .is_some_and(|reported| second < reported + DEBUG_INTERVAL)
        {
            return None;
        }
        self.reported = Some(second);
        Some(Arc::clone(label))
    }
}

impl Switch {
    fn acked(&mut self, now: Instant, rtt: Duration) {
        self.rtt = rtt;
        self.count(now, 1, 0);
    }
}

impl Controller for Switch {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.inner.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.acked(now, rtt.get());
        self.inner.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        // quinn reports bytes where the reference counts packets.
        self.count(now, 0, lost_bytes.div_ceil(self.mtu.max(1)).max(1));
        self.inner
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu);
        self.inner.on_mtu_update(new_mtu);
        if let Some(label) = self
            .debug
            .as_ref()
            .filter(|_| self.rate.load(Ordering::Relaxed) > 0)
        {
            debug!("{label}: [brutal] SetMaxDatagramSize: {new_mtu}");
        }
    }

    fn window(&self) -> u64 {
        let rate = self.rate.load(Ordering::Relaxed);
        if rate == 0 {
            return self.inner.window();
        }
        if self.rtt.is_zero() {
            return INITIAL_WINDOW;
        }
        // The reference doubles this and paces at the rate. quinn paces by the window alone,
        // at a quarter over it, so the window is the rate's worth of one round trip.
        ((rate as f64 * self.rtt.as_secs_f64() / self.ack_rate) as u64).max(INITIAL_WINDOW)
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Switch {
            rate: Arc::clone(&self.rate),
            inner: self.inner.clone_box(),
            started: self.started,
            slots: self.slots,
            ack_rate: self.ack_rate,
            rtt: self.rtt,
            mtu: self.mtu,
            debug: self.debug.clone(),
            reported: self.reported,
        })
    }

    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Builds a [`Switch`] over what `base` builds.
pub struct SwitchFactory<F> {
    base: Arc<F>,
    debug: Option<Arc<str>>,
}

impl<F: ControllerFactory + Send + Sync + 'static> SwitchFactory<F> {
    pub fn new(base: F) -> Arc<Self> {
        Arc::new(SwitchFactory {
            base: Arc::new(base),
            debug: None,
        })
    }

    /// A factory whose controllers report their ack rate at debug level under `label` while a
    /// rate holds, as Hysteria's `brutal_debug` does.
    pub fn debugged(base: F, label: &str) -> Arc<Self> {
        Arc::new(SwitchFactory {
            base: Arc::new(base),
            debug: Some(Arc::from(label)),
        })
    }
}

impl<F: ControllerFactory + Send + Sync + 'static> ControllerFactory for SwitchFactory<F> {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Switch {
            rate: Arc::new(AtomicU64::new(0)),
            inner: Arc::clone(&self.base).build(now, current_mtu),
            started: now,
            slots: [Slot::default(); SLOTS],
            ack_rate: 1.0,
            rtt: Duration::ZERO,
            mtu: u64::from(current_mtu),
            debug: self.debug.clone(),
            reported: None,
        })
    }
}

/// quinn's BBR as a Hysteria `bbr_profile` (`congestion_meta2.Profile` in sing-quic) tunes it:
/// the gains of STARTUP and PROBE_BW and how long STARTUP lasts. `standard`, or none, is quinn's
/// own BBR; the reference's other knobs have no counterpart in it.
pub fn bbr(profile: &str) -> Result<quinn::congestion::BbrConfig, String> {
    let mut config = quinn::congestion::BbrConfig::default();
    match profile {
        "" | "standard" => {}
        "conservative" => {
            config
                .high_gain(2.25)
                .high_cwnd_gain(1.75)
                .cwnd_gain(1.75)
                .startup_rounds(2);
        }
        "aggressive" => {
            config
                .high_gain(3.0)
                .high_cwnd_gain(2.25)
                .cwnd_gain(2.5)
                .startup_rounds(4);
        }
        other => return Err(format!("unsupported BBR profile: {other}")),
    }
    Ok(config)
}

/// Holds `connection` to `bytes_per_second` from now on. False when its controller is not a
/// [`Switch`].
///
/// A peer that moves to a new address gets a new controller (RFC 9000 §9.4), which starts
/// without a rate: the connection is watched while it lasts and the new one held to it too.
pub fn set_rate(connection: &quinn::Connection, bytes_per_second: u64) -> bool {
    if !store_rate(connection, bytes_per_second) {
        return false;
    }
    let connection = connection.clone();
    tokio::spawn(async move {
        let mut remote = connection.remote_address();
        let mut check = tokio::time::interval(PATH_CHECK);
        check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = connection.closed() => return,
                _ = check.tick() => {}
            }
            let now = connection.remote_address();
            if now != remote {
                remote = now;
                store_rate(&connection, bytes_per_second);
            }
        }
    });
    true
}

/// How often a connection held to a rate is checked for a new path.
const PATH_CHECK: Duration = Duration::from_secs(1);

fn store_rate(connection: &quinn::Connection, bytes_per_second: u64) -> bool {
    match connection
        .congestion_state()
        .into_any()
        .downcast::<Switch>()
    {
        Ok(switch) => {
            switch.rate.store(bytes_per_second, Ordering::Relaxed);
            true
        }
        Err(_) => false,
    }
}

/// Share of a round's bytes lost above which what is in flight is bounded, as BBRv2's
/// `inflight_hi`; random loss of a lossy link stays below it.
const LOSS_THRESHOLD: f64 = 0.02;
/// Packets a round must account for before it is judged.
const ROUND_PACKETS: u64 = 16;

/// `inner` with what it keeps in flight bounded by 0.7 of what got through in a round trip (BBRv2's
/// `beta`) once a round loses more than [`LOSS_THRESHOLD`]; the bound grows by an eighth a round
/// without loss until `inner`'s window is the smaller. quinn's BBR (v1) ignores loss: against a receiver
/// slower than the sender its window grows without end, and most of what it sends is dropped.
pub struct Bounded {
    inner: Box<dyn Controller>,
    bound: Option<u64>,
    mtu: u64,
    rtt: Duration,
    round_start: Option<Instant>,
    acked: u64,
    lost: u64,
}

impl Bounded {
    fn judge(&mut self, now: Instant) {
        let start = *self.round_start.get_or_insert(now);
        let length = now.saturating_duration_since(start);
        if length < self.rtt
            || self.acked + self.lost < ROUND_PACKETS * self.mtu
            || length.is_zero()
        {
            return;
        }
        if self.lost as f64 > (self.acked + self.lost) as f64 * LOSS_THRESHOLD {
            let delivered =
                (self.acked as f64 * self.rtt.as_secs_f64() / length.as_secs_f64()) as u64;
            let bound = (delivered * 7 / 10).max(ROUND_PACKETS * self.mtu);
            self.bound = Some(self.bound.map_or(bound, |old| old.min(bound)));
        } else if let Some(bound) = self.bound {
            let grown = bound + bound / 8;
            self.bound = (grown < self.inner.window()).then_some(grown);
        }
        self.round_start = Some(now);
        self.acked = 0;
        self.lost = 0;
    }
}

impl Controller for Bounded {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.inner.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.inner.on_ack(now, sent, bytes, app_limited, rtt);
        self.rtt = rtt.get();
        self.acked += bytes;
        self.judge(now);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.inner
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        self.lost += lost_bytes;
        self.judge(now);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu);
        self.inner.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        let window = self.inner.window();
        self.bound.map_or(window, |bound| window.min(bound))
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Bounded {
            inner: self.inner.clone_box(),
            bound: self.bound,
            mtu: self.mtu,
            rtt: self.rtt,
            round_start: self.round_start,
            acked: self.acked,
            lost: self.lost,
        })
    }

    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Builds a [`Bounded`] over what `base` builds.
pub struct BoundedFactory<F> {
    base: Arc<F>,
}

impl<F: ControllerFactory + Send + Sync + 'static> BoundedFactory<F> {
    pub fn new(base: F) -> BoundedFactory<F> {
        BoundedFactory {
            base: Arc::new(base),
        }
    }
}

impl<F: ControllerFactory + Send + Sync + 'static> ControllerFactory for BoundedFactory<F> {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Bounded {
            inner: Arc::clone(&self.base).build(now, current_mtu),
            bound: None,
            mtu: u64::from(current_mtu),
            rtt: Duration::ZERO,
            round_start: None,
            acked: 0,
            lost: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rate_takes_the_window_over_and_loss_raises_it_within_bounds() {
        let now = Instant::now();
        let built = SwitchFactory::new(quinn::congestion::CubicConfig::default()).build(now, 1200);
        let Ok(mut switch) = built.into_any().downcast::<Switch>() else {
            panic!("the factory did not build a Switch")
        };
        switch.rate.store(1_000_000, Ordering::Relaxed);
        assert_eq!(
            switch.window(),
            INITIAL_WINDOW,
            "no round trip measured yet"
        );
        for _ in 0..100 {
            switch.acked(now, Duration::from_millis(100));
        }
        assert_eq!(switch.window(), 100_000);
        // A third lost: the rate is raised by no more than the floor of the ack rate allows.
        switch.on_congestion_event(now, now, false, 50 * 1200);
        assert_eq!(switch.window(), 125_000);
        // A clone, which is what a connection hands out, sets the rate of the original.
        let Ok(clone) = switch.clone_box().into_any().downcast::<Switch>() else {
            panic!("the clone is not a Switch")
        };
        clone.rate.store(0, Ordering::Relaxed);
        assert!(
            switch.window() < 100_000,
            "the controller under it is in charge again"
        );
    }

    #[test]
    fn brutal_debug_reports_every_two_seconds_while_a_rate_holds() {
        let now = Instant::now();
        let built = SwitchFactory::debugged(
            quinn::congestion::CubicConfig::default(),
            "inbound/hysteria2[in]",
        )
        .build(now, 1200);
        let Ok(mut switch) = built.into_any().downcast::<Switch>() else {
            panic!("the factory did not build a Switch")
        };
        assert!(
            switch.reporting(0).is_none(),
            "no rate, no Brutal to report on"
        );
        switch.rate.store(1_000_000, Ordering::Relaxed);
        let due: Vec<bool> = (0..5)
            .map(|second| switch.reporting(second).is_some())
            .collect();
        assert_eq!(due, [true, false, true, false, true]);
        let quiet = SwitchFactory::new(quinn::congestion::CubicConfig::default()).build(now, 1200);
        let Ok(mut quiet) = quiet.into_any().downcast::<Switch>() else {
            panic!("the factory did not build a Switch")
        };
        quiet.rate.store(1_000_000, Ordering::Relaxed);
        assert!(quiet.reporting(0).is_none(), "reports were not asked for");
    }

    #[test]
    fn bbr_profiles_are_the_reference_s_names() {
        for profile in ["", "standard", "conservative", "aggressive"] {
            assert!(bbr(profile).is_ok(), "{profile}");
        }
        assert_eq!(bbr("fast").unwrap_err(), "unsupported BBR profile: fast");
    }

    /// A controller that never slows down, as quinn's BBR against a slow receiver.
    #[derive(Clone)]
    struct Unbounded;

    impl Controller for Unbounded {
        fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}
        fn on_mtu_update(&mut self, _: u16) {}
        fn window(&self) -> u64 {
            u64::MAX / 2
        }
        fn clone_box(&self) -> Box<dyn Controller> {
            Box::new(self.clone())
        }
        fn initial_window(&self) -> u64 {
            12_000
        }
        fn into_any(self: Box<Self>) -> Box<dyn Any> {
            self
        }
    }

    /// One round trip of `packets` acked and `lost` lost, ending at `now`.
    fn round(bounded: &mut Bounded, now: &mut Instant, packets: u64, lost: u64) {
        let rtt = Duration::from_millis(10);
        bounded.rtt = rtt;
        for _ in 0..packets {
            bounded.acked += 1200;
        }
        bounded.lost += lost * 1200;
        *now += rtt;
        bounded.judge(*now);
    }

    #[test]
    fn heavy_loss_bounds_the_window_and_rounds_without_it_lift_the_bound() {
        let mut now = Instant::now();
        let mut bounded = Bounded {
            inner: Box::new(Unbounded),
            bound: None,
            mtu: 1200,
            rtt: Duration::ZERO,
            round_start: Some(now),
            acked: 0,
            lost: 0,
        };
        round(&mut bounded, &mut now, 1000, 10);
        assert_eq!(
            bounded.bound, None,
            "1% loss is a lossy link's, not the receiver's"
        );
        round(&mut bounded, &mut now, 1000, 200);
        assert_eq!(
            bounded.window(),
            1000 * 1200 * 7 / 10,
            "bounded below what got through in the round trip"
        );
        round(&mut bounded, &mut now, 1000, 0);
        assert_eq!(bounded.window(), 1000 * 1200 * 7 / 10 * 9 / 8);
        for _ in 0..400 {
            round(&mut bounded, &mut now, 1000, 0);
        }
        assert_eq!(
            bounded.bound, None,
            "the bound is lifted once the controller under it is smaller"
        );
    }

    fn rate(connection: &quinn::Connection) -> u64 {
        let state = connection.congestion_state();
        let switch = state.into_any().downcast::<Switch>().ok().unwrap();
        switch.rate.load(Ordering::Relaxed)
    }

    #[allow(
        deprecated,
        reason = "rustls deprecates its ring provider for lacking post-quantum groups; a test needs none"
    )]
    fn provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    fn data(name: &str) -> Vec<u8> {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../modules/system/tls/tests/data")
                .join(name),
        )
        .unwrap()
    }

    /// A client that moves to another address gets a new controller on the server, without a
    /// rate: the server's Brutal fell back to the controller under it for good.
    #[tokio::test]
    async fn a_rate_holds_after_the_peer_moves() {
        use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};

        let tls = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(&data("server.pem")).unwrap()],
                PrivateKeyDer::from_pem_slice(&data("server.key")).unwrap(),
            )
            .unwrap();
        let mut transport = quinn::TransportConfig::default();
        transport.congestion_controller_factory(SwitchFactory::new(
            quinn::congestion::CubicConfig::default(),
        ));
        let mut config =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
        config.transport_config(Arc::new(transport));
        let server = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(&data("ca.pem")).unwrap())
            .unwrap();
        let tls = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(tls).unwrap(),
        )));
        let address = server.local_addr().unwrap();
        let (connection, accepted) = tokio::join!(
            async { client.connect(address, "example.com").unwrap().await },
            async { server.accept().await.unwrap().await }
        );
        let (connection, accepted) = (connection.unwrap(), accepted.unwrap());
        assert!(set_rate(&accepted, 1_000_000));

        client
            .rebind(std::net::UdpSocket::bind("127.0.0.2:0").unwrap())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while accepted.remote_address().ip() != std::net::Ipv4Addr::new(127, 0, 0, 2)
            || rate(&accepted) != 1_000_000
        {
            assert!(
                Instant::now() < deadline,
                "server sees {} at rate {}",
                accepted.remote_address(),
                rate(&accepted)
            );
            let _ = connection.send_datagram(bytes::Bytes::from_static(b"ping"));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
