//! A connection to the Admin API holds one of few places: one that sends nothing is answered and
//! closed soon, and a request whose client went away is known to be abandoned.
#![cfg(feature = "api")]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
use base64::Engine;
use ui::options::{AdminRole, AdminUser};

/// Starts the API on a free loopback port with one admin user; the requests go to `serve`.
fn start(serve: impl FnOnce(ui::Requests) + Send + 'static) -> String {
    // The least cost there is: under emulation a hash of the default one takes seconds.
    let cost = Params::new(8, 1, 1, None).unwrap();
    let hash = Argon2::new(Algorithm::Argon2id, Version::V0x13, cost)
        .hash_password_with_salt(b"secret", b"0123456789abcdef")
        .unwrap()
        .to_string();
    let users = vec![AdminUser {
        username: "admin".into(),
        password_hash: hash,
        role: AdminRole::Admin,
    }];
    let address = format!("127.0.0.1:{}", ours_testkit::free_port());
    let (started, listening) = std::sync::mpsc::channel();
    let server = address.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let requests = ui::listen(&server, &users).await.unwrap();
            started.send(requests).unwrap();
            std::future::pending::<()>().await;
        })
    });
    serve(listening.recv().unwrap());
    address
}

#[test]
fn a_client_that_sends_nothing_is_answered_408() {
    // Held and never served: the request is never read to the end anyway.
    let address = start(|requests| {
        std::thread::spawn(move || {
            let _held = requests;
            std::thread::park();
        });
    });
    let started = Instant::now();
    let mut client = TcpStream::connect(&address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    let reply = String::from_utf8_lossy(&reply);
    assert!(
        reply.starts_with("HTTP/1.1 408 ") && started.elapsed() < Duration::from_secs(10),
        "after {:?}: {reply}",
        started.elapsed()
    );
}

#[test]
fn a_request_its_client_left_is_abandoned() {
    let (sender, taken) = std::sync::mpsc::channel();
    let address = start(move |mut requests| {
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                while let Some(request) = requests.next().await {
                    sender.send(request).unwrap();
                }
            })
        });
    });
    let mut client = TcpStream::connect(&address).unwrap();
    let body = "{}";
    client
        .write_all(
            format!(
                "POST /api/v1/apply HTTP/1.1\r\nHost: {address}\r\nAuthorization: Basic {}\r\nContent-Length: {}\r\n\r\n{body}",
                base64::engine::general_purpose::STANDARD.encode("admin:secret"),
                body.len()
            )
            .as_bytes(),
        )
        .unwrap();
    let request = taken.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(!request.abandoned(), "abandoned while its client waits");
    drop(client);
    let deadline = Instant::now() + Duration::from_secs(3);
    while !request.abandoned() {
        assert!(
            Instant::now() < deadline,
            "the client left, the request still waits"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(feature = "dashboard")]
#[test]
fn head_is_answered_as_get_without_the_body() {
    let address = start(|requests| {
        std::thread::spawn(move || {
            let _held = requests;
            std::thread::park();
        });
    });
    let mut client = TcpStream::connect(&address).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    client
        .write_all(
            format!(
                "HEAD / HTTP/1.1\r\nHost: {address}\r\nAuthorization: Basic {}\r\n\r\n",
                base64::engine::general_purpose::STANDARD.encode("admin:secret"),
            )
            .as_bytes(),
        )
        .unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    let reply = String::from_utf8_lossy(&reply);
    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
    assert!(
        head.starts_with("HTTP/1.1 200 ")
            && head.contains("Content-Type: text/html")
            && body.is_empty(),
        "{reply}"
    );
}
