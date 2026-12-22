//! The offset the `ntp` component measures is the time of its instance, and a reload that drops
//! the section gives the system's time back.

use std::sync::LazyLock;
use std::time::{Duration, SystemTime};

use ours_api::Module;
use ours_clock::Clock;
use ours_kernel::{Instance, Modules, Runtime};

static LIST: &[Module] = &[
    ours_mod_dispatch::MODULE,
    ours_mod_dial::MODULE,
    ours_mod_tls::MODULE,
    ours_mod_cache::MODULE,
    ours_mod_direct::INBOUND,
    ours_mod_direct::OUTBOUND,
    ours_mod_ntp::MODULE,
];

static MODULES: LazyLock<Modules> = LazyLock::new(|| Modules::new(LIST).unwrap());

const AHEAD: Duration = Duration::from_secs(3600);

/// A server whose clock is an hour ahead of this one.
#[expect(
    clippy::disallowed_methods,
    reason = "the test compares with the host's time"
)]
async fn time_server() -> std::net::SocketAddr {
    use ours_mod_ntp::Message;
    use tokio::net::UdpSocket;
    let socket = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    ours_api::task::spawn(async move {
        let mut buffer = [0; 48];
        while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
            let request = Message::decode(&buffer[..length]).unwrap();
            let now = SystemTime::now() + AHEAD;
            let mut response = Message {
                li_vn_mode: 0x24,
                stratum: 1,
                ..Message::default()
            };
            response.origin = request.transmit;
            response.reference = Message::stamp(now);
            response.receive = Message::stamp(now);
            response.transmit = Message::stamp(now);
            let _ = socket.send_to(&response.encode(), from).await;
        }
    });
    address
}

#[expect(
    clippy::disallowed_methods,
    reason = "the test compares with the host's time"
)]
fn ahead(clock: &Clock) -> Duration {
    clock
        .now()
        .duration_since(SystemTime::now())
        .unwrap_or_default()
}

#[tokio::test]
async fn the_measured_offset_is_the_instance_time_until_ntp_is_dropped() {
    let address = time_server().await;
    let with_ntp = format!(
        r#"{{"ntp": {{"server": "{}:{}", "interval": "1h"}}, "outbounds": {{"out": {{"direct": null}}}}, "route": {{"final": {{"outbound": "out"}}}}}}"#,
        address.ip(),
        address.port()
    );
    let without =
        r#"{"outbounds": {"out": {"direct": null}}, "route": {"final": {"outbound": "out"}}}"#;
    let runtime = Runtime::new(&[]).unwrap();
    let mut instance = Instance::new(
        &ours_testkit::config(with_ntp.as_bytes(), &MODULES.decoders()),
        &MODULES,
    )
    .unwrap();
    instance.start(&runtime).await.unwrap();
    let clock = instance.clock().clone();
    for _ in 0..400 {
        if ahead(&clock) > AHEAD - Duration::from_secs(5) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let measured = ahead(&clock);
    assert!(
        measured > AHEAD - Duration::from_secs(5) && measured < AHEAD + Duration::from_secs(5),
        "instance time ahead by {measured:?}, expected about {AHEAD:?}"
    );

    instance
        .reload(
            &ours_testkit::config(without.as_bytes(), &MODULES.decoders()),
            &MODULES,
            &runtime,
        )
        .await
        .unwrap();
    assert!(
        ahead(&clock) < Duration::from_secs(1),
        "without ntp the time is the system's, ahead by {:?}",
        ahead(&clock)
    );
    instance.close(&runtime).await;
}
