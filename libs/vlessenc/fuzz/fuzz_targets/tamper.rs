//! Runs a handshake and an exchange of data between a client and a server over a relay that flips
//! bytes and cuts the stream where the input says. What comes through untouched must arrive whole;
//! what is touched may fail but must never arrive altered.

#![no_main]

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use libfuzzer_sys::fuzz_target;
use ml_kem::{DecapsulationKey768, KeyExport};
use ours_vlessenc::{Client, Server};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex};
use x25519_dalek::{PublicKey, StaticSecret};

type Edits = Vec<(usize, u8)>;

async fn pump(mut from: impl AsyncRead + Unpin, mut to: impl AsyncWrite + Unpin, edits: Edits) {
    let mut at = 0;
    let mut buf = [0; 4096];
    while let Ok(n @ 1..) = from.read(&mut buf).await {
        for (i, byte) in buf[..n].iter_mut().enumerate() {
            for &(offset, xor) in &edits {
                if offset == at + i {
                    if xor == 0 {
                        let _ = to.write_all(&buf[..i]).await;
                        let _ = to.shutdown().await;
                        return;
                    }
                    *byte ^= xor;
                }
            }
        }
        if to.write_all(&buf[..n]).await.is_err() {
            return;
        }
        at += n;
    }
    let _ = to.shutdown().await;
}

async fn connection(client: &Client, server: &Server, message: &[u8], edits: [Edits; 2]) {
    let touched = edits.iter().any(|edits| !edits.is_empty());
    let (client_end, relay_client) = duplex(1 << 16);
    let (relay_server, server_end) = duplex(1 << 16);
    let [forward, backward] = edits;
    let (client_read, client_write) = tokio::io::split(relay_client);
    let (server_read, server_write) = tokio::io::split(relay_server);
    let relay = async {
        tokio::join!(
            pump(client_read, server_write, forward),
            pump(server_read, client_write, backward)
        )
    };
    let serving = async {
        let mut stream = server.accept(server_end).await?;
        let mut got = Vec::new();
        let read = stream.read_to_end(&mut got).await;
        let _ = stream.write_all(b"reply").await;
        let _ = stream.shutdown().await;
        std::io::Result::Ok((got, read.is_ok()))
    };
    let calling = async {
        let mut stream = client.connect(client_end).await?;
        stream.write_all(message).await?;
        stream.shutdown().await?;
        let mut got = Vec::new();
        let read = stream.read_to_end(&mut got).await;
        std::io::Result::Ok((got, read.is_ok()))
    };
    let (_, served, called) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(relay, serving, calling)
    })
    .await
    .expect("a stream hung");
    if let Ok((got, _)) = &served {
        assert!(
            message.starts_with(got),
            "the server read what was not sent"
        );
    }
    if let Ok((got, _)) = &called {
        assert!(
            b"reply".starts_with(got),
            "the client read what was not sent"
        );
    }
    if !touched {
        assert_eq!(served.ok(), Some((message.to_vec(), true)));
        assert_eq!(called.ok(), Some((b"reply".to_vec(), true)));
    }
}

fn public(secret: &[u8]) -> Vec<u8> {
    if secret.len() == 32 {
        let secret = StaticSecret::from(<[u8; 32]>::try_from(secret).unwrap());
        PublicKey::from(&secret).as_bytes().to_vec()
    } else {
        let key = DecapsulationKey768::from_seed(secret.try_into().unwrap());
        key.encapsulation_key().to_bytes().to_vec()
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&[mode, flags, length], edits)) = data.split_first_chunk::<3>() else {
        return;
    };
    let mode = ["native", "xorpub", "random"][usize::from(mode) % 3];
    let rtt = if flags & 1 != 0 { "0rtt" } else { "1rtt" };
    let seed = [flags | 1; 64];
    let secret = if flags & 2 != 0 {
        &seed[..]
    } else {
        &seed[..32]
    };
    let client = Client::with_cipher(
        &format!(
            "mlkem768x25519plus.{mode}.{rtt}.100-35-35.{}",
            B64.encode(public(secret))
        ),
        flags & 4 != 0,
    )
    .unwrap()
    .unwrap();
    let server = Server::new(&format!(
        "mlkem768x25519plus.{mode}.60s.100-35-35.{}",
        B64.encode(secret)
    ))
    .unwrap()
    .unwrap();
    let message = vec![flags; usize::from(length) * 4];
    let edits_of = |connection: u8| {
        let mut out = [Edits::new(), Edits::new()];
        for edit in edits
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|edit| edit[0] & 1 == connection)
        {
            let offset = usize::from(u16::from_le_bytes([edit[1], edit[2]])) % 2400;
            out[usize::from(edit[0] >> 1) & 1].push((offset, edit[3]));
        }
        out
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        connection(&client, &server, &message, edits_of(0)).await;
        connection(&client, &server, &message, edits_of(1)).await;
    });
});
