//! Certificates are checked at the instance's time, which the `ntp` service corrects: a router
//! whose clock is a month behind cannot trust a certificate issued since.

use std::path::Path;
use std::time::Duration;

use ours_codec::types::Listable;
use ours_mod_tls::{Certificates, Client, Server};
use ours_ntp_wire::ClockOffset;
use ours_ntp_wire::clock::Clock;
use ours_tls_options::{InboundTLSOptions, OutboundTLSOptions, OutboundUTLSOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn text(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(name),
    )
    .unwrap()
}

async fn exchange(client: &Client, server: &Server) -> std::io::Result<()> {
    let (near, far) = tokio::io::duplex(64 * 1024);
    let serving = async {
        let mut stream = server.accept(far).await?;
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await?;
        stream.write_all(&buf).await?;
        stream.flush().await
    };
    let connecting = async {
        let mut stream = client.connect(near).await?;
        stream.write_all(b"hi").await?;
        stream.flush().await?;
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.map(drop)
    };
    let (served, connected) = tokio::join!(serving, connecting);
    connected.and(served)
}

#[tokio::test]
async fn certificates_are_checked_at_the_ntp_time() {
    let server = Server::new(&InboundTLSOptions {
        enabled: true,
        certificate: Listable(vec![text("server.pem")]),
        key: Listable(vec![text("server.key")]),
        ..Default::default()
    })
    .unwrap();
    let clock = Clock::default();
    let store = Certificates::with_clock(None, clock.clone()).unwrap();
    // Another instance, whose time stays the system's.
    let other = Certificates::new(None).unwrap();
    let plain = OutboundTLSOptions {
        enabled: true,
        server_name: "example.com".to_string(),
        certificate: Listable(vec![text("ca.pem")]),
        ..Default::default()
    };
    let utls = OutboundTLSOptions {
        utls: Some(OutboundUTLSOptions {
            enabled: true,
            fingerprint: "chrome".to_string(),
        }),
        ..plain.clone()
    };
    for (name, options) in [("rustls", plain), ("utls", utls)] {
        // A client of its own for each, as a resumed session shows no certificate.
        let client = || Client::new(&options, "", &store).unwrap();
        exchange(&client(), &server)
            .await
            .unwrap_or_else(|error| panic!("{name} at the system time: {error}"));
        // The test certificates are valid from 2026-11-02.
        let behind = Duration::from_secs(10 * 365 * 86400);
        clock.set_offset(ClockOffset::from_nanos(-(behind.as_nanos() as i128)));
        let error = exchange(&client(), &server).await.err();
        let elsewhere = exchange(&Client::new(&options, "", &other).unwrap(), &server).await;
        clock.set_offset(ClockOffset::default());
        elsewhere.unwrap_or_else(|error| panic!("{name}: another instance's clock moved: {error}"));
        let error = error.unwrap_or_else(|| {
            panic!("{name}: a certificate not valid yet at the NTP time was accepted")
        });
        assert!(
            error.to_string().contains("not valid before"),
            "{name}: {error}"
        );
    }
}
