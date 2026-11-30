//! Local benchmark endpoint: encrypted_endpoint <dot|h2> <port> <certificate> <key>.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ours_mod_dns::{Message, response, transport};
use std::{net::IpAddr, sync::Arc};
use tokio::net::TcpListener;
fn answer(raw: &[u8]) -> Vec<u8> {
    let q = Message::parse(raw).unwrap();
    response::addresses(
        q.id,
        &q.questions[0],
        &[IpAddr::from([203, 0, 113, 10])],
        60,
    )
    .write()
}
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<_> = std::env::args().collect();
    let dot = args[1] == "dot";
    let tls = ours_mod_tls::Server::new(&ours_tls_options::InboundTLSOptions {
        enabled: true,
        certificate_path: args[3].clone(),
        key_path: args[4].clone(),
        alpn: ours_codec::types::Listable(if dot { vec![] } else { vec!["h2".into()] }),
        ..Default::default()
    })
    .unwrap();
    let listener = TcpListener::bind(format!("127.0.0.1:{}", args[2]))
        .await
        .unwrap();
    println!("READY");
    loop {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = Arc::clone(&tls);
        tokio::spawn(async move {
            let Ok(mut stream) = tls.accept(tcp).await else {
                return;
            };
            if dot {
                while let Ok(q) = transport::read_message(&mut stream).await {
                    let raw = answer(&q.write());
                    if transport::write_message(&mut stream, &raw).await.is_err() {
                        break;
                    }
                }
            } else {
                let Ok(mut conn) = h2::server::handshake(stream).await else {
                    return;
                };
                while let Some(Ok((request, mut respond))) = conn.accept().await {
                    tokio::spawn(async move {
                        let raw = if request.method() == "GET" {
                            let Some(query) =
                                request.uri().query().and_then(|q| q.strip_prefix("dns="))
                            else {
                                return;
                            };
                            let Ok(raw) = URL_SAFE_NO_PAD.decode(query) else {
                                return;
                            };
                            raw
                        } else {
                            let mut body = request.into_body();
                            let mut raw = Vec::new();
                            while let Some(Ok(chunk)) = body.data().await {
                                raw.extend_from_slice(&chunk);
                                let _ = body.flow_control().release_capacity(chunk.len());
                            }
                            raw
                        };
                        let response = http::Response::builder()
                            .header("content-type", "application/dns-message")
                            .body(())
                            .unwrap();
                        if let Ok(mut send) = respond.send_response(response, false) {
                            let _ = send.send_data(bytes::Bytes::from(answer(&raw)), true);
                        }
                    });
                }
            }
        });
    }
}
