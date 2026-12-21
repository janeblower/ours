//! Test endpoint for DNS over QUIC and HTTP/3:
//! quic_endpoint <address> <certificate> <key>, serving DoQ on udp/853 and DoH3 on udp/443.
//! A queries are answered with 198.51.100.53 over DoQ and 198.51.100.54 over DoH3, so a check
//! can tell which one answered.
use ours_mod_dns::{Message, response};
use ours_quinn_ext::h3;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

#[allow(
    deprecated,
    reason = "rustls deprecates its ring provider for lacking post-quantum groups; an example needs none"
)]
fn endpoint(
    address: IpAddr,
    port: u16,
    alpn: &str,
    certificate: &str,
    key: &str,
) -> ours_quic::Endpoint {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(certificate)
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_file(key).unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(chain, key)
    .unwrap();
    tls.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    let config = ours_quic::server_config(tls, Default::default()).unwrap();
    ours_quic::Endpoint::server(config, SocketAddr::new(address, port)).unwrap()
}

fn answer(query: &Message, last: u8) -> Vec<u8> {
    response::addresses(
        query.id,
        &query.questions[0],
        &[IpAddr::from([198, 51, 100, last])],
        60,
    )
    .write()
}

async fn doq(endpoint: ours_quic::Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        ours_api::task::spawn(async move {
            let Ok(connection) = incoming.await else {
                return;
            };
            while let Ok((mut send, mut recv)) = connection.accept_bi().await {
                ours_api::task::spawn(async move {
                    let Ok(data) = recv.read_to_end(65537).await else {
                        return;
                    };
                    let Some(Ok(query)) = data.get(2..).map(Message::parse) else {
                        return;
                    };
                    let reply = answer(&query, 53);
                    let _ = send.write_all(&(reply.len() as u16).to_be_bytes()).await;
                    let _ = send.write_all(&reply).await;
                    let _ = send.finish();
                    let _ = send.stopped().await;
                });
            }
        });
    }
}

async fn doh3(endpoint: ours_quic::Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        ours_api::task::spawn(async move {
            let Ok(connection) = incoming.await else {
                return;
            };
            let Ok(_control) = h3::open_server_control(&connection).await else {
                return;
            };
            ours_api::task::spawn(h3::drain_uni(connection.clone()));
            while let Ok((mut send, mut receive)) = connection.accept_bi().await {
                ours_api::task::spawn(async move {
                    let Ok(fields) = h3::read_headers(&mut receive, None).await else {
                        return;
                    };
                    let body = h3::read_body(&mut receive, 65535).await.unwrap_or_default();
                    let (status, reply) = match Message::parse(&body) {
                        Ok(query)
                            if h3::field(&fields, ":method") == Some("POST")
                                && h3::field(&fields, ":path") == Some("/dns-query") =>
                        {
                            ("200", answer(&query, 54))
                        }
                        _ => ("400", Vec::new()),
                    };
                    let _ = h3::respond(&mut send, &[(":status", status)], &reply).await;
                });
            }
        });
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let address: IpAddr = args[1].parse().unwrap();
    let quic = endpoint(address, 853, "doq", &args[2], &args[3]);
    let h3 = endpoint(address, 443, "h3", &args[2], &args[3]);
    println!("READY");
    tokio::join!(doq(quic), doh3(h3));
}
