//! TCP Brutal over a multiplexed session (sing-mux `brutal.go`): the client opens a stream to
//! [`EXCHANGE_DOMAIN`] and sends the rate it can receive at; the server answers with its own, and
//! each side sets Brutal on its socket at the lower of what it may send and what the peer receives.

use std::io;
use std::os::fd::OwnedFd;

use ours_api::Destination;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const EXCHANGE_DOMAIN: &str = "_BrutalBwExchange";
/// `BrutalMinSpeedBPS`.
pub const MIN_SPEED: u64 = 65536;
/// `C.MbpsToBps`.
const MBPS: u64 = 125_000;

/// Rates in bytes per second.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rates {
    pub send: u64,
    pub receive: u64,
}

impl Rates {
    /// The rates of `up_mbps` and `down_mbps`, refused below sing-mux's floor as sing-box does.
    pub fn from_mbps(up: i64, down: i64) -> Result<Rates, String> {
        let rate = |mbps: i64| u64::try_from(mbps).unwrap_or(0).saturating_mul(MBPS);
        let rates = Rates {
            send: rate(up),
            receive: rate(down),
        };
        if rates.send < MIN_SPEED {
            return Err("brutal: invalid upload speed".into());
        }
        if rates.receive < MIN_SPEED {
            return Err("brutal: invalid download speed".into());
        }
        Ok(rates)
    }
}

#[cfg(feature = "brutal")]
pub fn exchange_destination() -> Destination {
    Destination::Domain(EXCHANGE_DOMAIN.into(), 0)
}

pub fn is_exchange(destination: &Destination) -> bool {
    matches!(destination, Destination::Domain(name, _) if name.as_ref() == EXCHANGE_DOMAIN)
}

/// The client's half, over a stream already opened to the exchange destination: says what the
/// client receives at and sets Brutal on `socket` for what the server can take. Not having the
/// socket, or the kernel module, leaves the session as it is, as sing-mux only logs it.
#[cfg(feature = "brutal")]
pub async fn client_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    rates: Rates,
    socket: Option<&OwnedFd>,
) -> io::Result<()> {
    stream.write_all(&rates.receive.to_be_bytes()).await?;
    stream.flush().await?;
    let server_receive = read_response(&mut stream).await?;
    let _ = stream.shutdown().await;
    let send = rates.send.min(server_receive);
    let result = match socket {
        Some(socket) => set_tcp_brutal(socket, send),
        None => Err(io::Error::other(
            "brutal: nested multiplexing is not supported",
        )),
    };
    if let Err(error) = result {
        tracing::debug!("failed to enable TCP Brutal at client: {error}");
    }
    Ok(())
}

/// The server's half, after the stream's request named the exchange destination.
pub async fn server_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    rates: Option<Rates>,
    socket: Option<&OwnedFd>,
) -> io::Result<()> {
    let mut request = [0u8; 8];
    stream
        .read_exact(&mut request)
        .await
        .map_err(|error| io::Error::new(error.kind(), format!("read brutal request: {error}")))?;
    let client_receive = u64::from_be_bytes(request);
    let response = match rates {
        None => Err("brutal is not enabled by the server".to_string()),
        Some(rates) => {
            let send = rates.send.min(client_receive);
            let set = match socket {
                Some(socket) => set_tcp_brutal(socket, send),
                None => Err(io::Error::other(
                    "brutal: nested multiplexing is not supported",
                )),
            };
            match set {
                Ok(()) => Ok(rates.receive),
                Err(error) => Err(format!("enable TCP Brutal: {error}")),
            }
        }
    };
    stream.write_all(&encode_response(response)).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

#[cfg(feature = "brutal")]
fn set_tcp_brutal(socket: &OwnedFd, send: u64) -> io::Result<()> {
    ours_net_sys::set_tcp_brutal(socket, send)
}

#[cfg(not(feature = "brutal"))]
fn set_tcp_brutal(_: &OwnedFd, _: u64) -> io::Result<()> {
    Err(io::Error::other("brutal: not built in"))
}

fn encode_response(response: Result<u64, String>) -> Vec<u8> {
    match response {
        Ok(receive) => {
            let mut bytes = vec![1];
            bytes.extend_from_slice(&receive.to_be_bytes());
            bytes
        }
        Err(message) => {
            let mut bytes = vec![0];
            let mut length = message.len() as u64;
            loop {
                let byte = (length & 0x7f) as u8;
                length >>= 7;
                if length == 0 {
                    bytes.push(byte);
                    break;
                }
                bytes.push(byte | 0x80);
            }
            bytes.extend_from_slice(message.as_bytes());
            bytes
        }
    }
}

#[cfg(feature = "brutal")]
async fn read_response<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<u64> {
    if stream.read_u8().await? != 0 {
        return stream.read_u64().await;
    }
    let mut length = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = stream.read_u8().await?;
        length |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            break;
        }
    }
    if length > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "brutal: response too long",
        ));
    }
    let mut message = vec![0; length as usize];
    stream.read_exact(&mut message).await?;
    Err(io::Error::other(format!(
        "remote error: {}",
        String::from_utf8_lossy(&message)
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_follow_sing_box() {
        assert_eq!(
            Rates::from_mbps(100, 8),
            Ok(Rates {
                send: 12_500_000,
                receive: 1_000_000
            })
        );
        assert_eq!(
            Rates::from_mbps(0, 8).unwrap_err(),
            "brutal: invalid upload speed"
        );
        assert_eq!(
            Rates::from_mbps(8, -1).unwrap_err(),
            "brutal: invalid download speed"
        );
    }

    #[test]
    fn responses_are_sing_mux_frames() {
        assert_eq!(encode_response(Ok(258)), [1, 0, 0, 0, 0, 0, 0, 1, 2]);
        let message = "x".repeat(200);
        let encoded = encode_response(Err(message.clone()));
        assert_eq!(&encoded[..3], &[0, 0xc8, 0x01]);
        assert_eq!(&encoded[3..], message.as_bytes());
    }

    #[tokio::test]
    async fn a_server_without_brutal_says_so() {
        let (client, server) = tokio::io::duplex(1024);
        let serving = ours_api::task::spawn(server_exchange(server, None, None));
        let (mut reader, mut writer) = tokio::io::split(client);
        writer.write_all(&1_000_000u64.to_be_bytes()).await.unwrap();
        let error = read_response(&mut reader).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "remote error: brutal is not enabled by the server"
        );
        serving.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn the_exchange_runs_both_ways_without_a_socket() {
        let (client, server) = tokio::io::duplex(1024);
        let rates = Rates {
            send: 1 << 20,
            receive: 1 << 21,
        };
        let serving = ours_api::task::spawn(server_exchange(server, Some(rates), None));
        let error = client_exchange(client, rates, None).await.unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("remote error: enable TCP Brutal"),
            "{error}"
        );
        serving.await.unwrap().unwrap();
    }
}
