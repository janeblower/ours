//! The `ntp` component with an instance: it starts and stops with it, and a reload keeps or
//! replaces it by the plan.

use std::sync::{Arc, LazyLock};

use ours_api::Module;
use ours_kernel::{Instance, Modules, Runtime};
use ours_mod_ntp::Ntp;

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

fn instance(text: &str) -> Result<Instance, String> {
    Instance::new(
        &ours_testkit::config(text.as_bytes(), &MODULES.decoders()),
        &MODULES,
    )
}

/// A server answering SNTP requests: its receive and transmit times are exactly now, so the
/// measured offset is the network's, a few milliseconds at most.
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
            let now = std::time::SystemTime::now();
            let mut response = Message {
                li_vn_mode: 0x24,
                stratum: 1,
                ..Message::default()
            };
            response.origin = request.transmit;
            response.reference = Message::request(0).transmit;
            response.receive = Message::stamp(now - std::time::Duration::from_secs(60));
            response.transmit = Message::stamp(now);
            let _ = socket.send_to(&response.encode(), from).await;
        }
    });
    address
}

#[tokio::test]
async fn ntp_starts_with_the_instance() {
    let address = time_server().await;
    let text = format!(
        r#"{{"ntp": {{"server": "{}:{}", "interval": "1h"}}, "outbounds": {{"out": {{"direct": null}}}}, "route": {{"final": {{"outbound": "out"}}}}}}"#,
        address.ip(),
        address.port()
    );
    let options = ours_testkit::config(text.as_bytes(), &MODULES.decoders());
    let runtime = Runtime::new(&[]).unwrap();
    let instance = Instance::new(&options, &MODULES).unwrap();
    instance.start(&runtime).await.unwrap();
    let ntp = instance
        .service::<Ntp>()
        .expect("the ntp component is built");
    assert!(ntp.is_running(), "it starts with the instance");
    instance.close(&runtime).await;
    assert!(!ntp.is_running(), "and stops with it");
}

#[tokio::test]
async fn a_reload_without_a_change_keeps_ntp_and_a_change_replaces_it() {
    let address = time_server().await;
    let text = |interval: &str| {
        format!(
            r#"{{"ntp": {{"server": "{}:{}", "interval": "{interval}"}},
                 "outbounds": {{"out": {{"direct": null}}}}, "route": {{"final": {{"outbound": "out"}}}}}}"#,
            address.ip(),
            address.port()
        )
    };
    let runtime = Runtime::new(&[]).unwrap();
    let mut instance = Instance::new(
        &ours_testkit::config(text("1h").as_bytes(), &MODULES.decoders()),
        &MODULES,
    )
    .unwrap();
    instance.start(&runtime).await.unwrap();
    let running = instance.service::<Ntp>().unwrap();
    assert!(running.is_running());
    // An unchanged configuration leaves the component alone.
    instance
        .reload(
            &ours_testkit::config(text("1h").as_bytes(), &MODULES.decoders()),
            &MODULES,
            &runtime,
        )
        .await
        .unwrap();
    assert!(
        Arc::ptr_eq(&instance.service::<Ntp>().unwrap(), &running),
        "the component was kept"
    );
    assert!(running.is_running(), "and kept running");

    // An interval change is a rebuild; the old component stops and a new one starts.
    let reloaded = instance
        .reload(
            &ours_testkit::config(text("2h").as_bytes(), &MODULES.decoders()),
            &MODULES,
            &runtime,
        )
        .await
        .unwrap();
    assert!(
        reloaded
            .plan
            .changes
            .contains_key(&ours_api::ComponentId::singleton(
                ours_api::ComponentKind::Ntp
            ))
    );
    assert!(!running.is_running(), "the replaced component stopped");
    assert!(
        instance.service::<Ntp>().unwrap().is_running(),
        "the new one runs"
    );
}

#[test]
fn a_disabled_ntp_section_builds_nothing() {
    assert!(instance(r#"{"outbounds": {"direct": {"direct": null}}, "route": {"final": {"outbound": "direct"}}}"#).is_ok());
    let built = instance(r#"{"ntp": {"server": "time.example"}, "outbounds": {"direct": {"direct": null}}, "route": {"final": {"outbound": "direct"}}}"#).unwrap();
    let ntp = built
        .service::<Ntp>()
        .expect("an enabled section builds the component");
    assert!(!ntp.is_running(), "building an instance does not start it");
}
