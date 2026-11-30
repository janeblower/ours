//! `tools fetch` and `tools connect` (`cmd/sing-box/cmd_tools*.go` in sing-box 1.14.4): a URL
//! or an address reached through an outbound of the configuration, built and started without its
//! inbounds.

use std::sync::Arc;
use std::time::Duration;

use ours_api::config::Config;
use ours_api::{Metadata, Network, Outbound};
use ours_kernel::{Instance, Runtime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The configuration when none is given: a direct connection, as sing-box makes one without
/// `config.json`.
const DIRECT: &str = "outbounds:\n  direct:\n    direct:\nroute:\n  final:\n    outbound: direct\n";

/// How long `connect -n udp` waits for replies once standard input has ended.
const UDP_LINGER: Duration = Duration::from_secs(5);

pub fn direct() -> Result<Config, String> {
    crate::subscriptions::load(DIRECT)
        .map(|loaded| loaded.config)
        .map_err(|error| error.located(DIRECT.as_bytes()))
}

pub fn run(
    config: &Config,
    args: &[String],
    flags: &std::collections::HashMap<String, String>,
) -> Result<(), String> {
    let (action, rest) = args
        .split_first()
        .ok_or_else(|| "tools: say what\nusage: ours tools fetch|connect ...".to_string())?;
    let network = flags.get("network").map(String::as_str);
    match action.as_str() {
        "fetch" if rest.is_empty() => {
            Err("usage: ours tools fetch [-o outbound] <url>...".to_string())
        }
        "fetch" if network.is_some() => Err("tools fetch: no --network".to_string()),
        "connect" if rest.len() != 1 => {
            Err("usage: ours tools connect [-o outbound] [-n tcp|udp] <host:port>".to_string())
        }
        "fetch" | "connect" => {
            let network = match network.unwrap_or("tcp") {
                "tcp" => Network::Tcp,
                "udp" => Network::Udp,
                other => return Err(format!("unknown network: {other}")),
            };
            let started = Started::new(config, flags.get("outbound").map(String::as_str))?;
            let result = started.block_on(async {
                match action.as_str() {
                    "fetch" => fetch(&started, rest).await,
                    _ => connect(&started, &rest[0], network).await,
                }
            });
            started.close();
            result
        }
        other => Err(format!(
            "tools: unknown action: {other}; available: fetch, connect"
        )),
    }
}

/// The configuration built, DNS and the outbounds started, nothing listening.
struct Started {
    instance: Instance,
    runtime: Runtime,
    outbound: Arc<dyn Outbound>,
    driver: tokio::runtime::Runtime,
}

impl Started {
    fn new(config: &Config, outbound: Option<&str>) -> Result<Started, String> {
        let instance = Instance::new(config, crate::modules::get())?;
        let outbound = match outbound {
            Some(tag) => Arc::clone(
                instance
                    .outbounds()
                    .get(tag)
                    .ok_or_else(|| format!("outbound not found: {tag}"))?,
            ),
            None => Arc::clone(instance.default_outbound()),
        };
        let runtime = Runtime::new(&[]).map_err(|error| format!("start runtime: {error}"))?;
        let driver = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| format!("start runtime: {error}"))?;
        instance.dns().start()?;
        for outbound in instance.outbounds().values() {
            runtime.shards()[0].enter(|| outbound.start());
        }
        Ok(Started {
            instance,
            runtime,
            outbound,
            driver,
        })
    }

    fn block_on<T>(&self, future: impl Future<Output = T>) -> T {
        self.driver.block_on(future)
    }

    fn close(self) {
        self.driver.block_on(self.instance.close(&self.runtime));
    }
}

async fn fetch(started: &Started, urls: &[String]) -> Result<(), String> {
    let tls = started
        .instance
        .service::<ours_tls_options::Tls>()
        .ok_or("the certificate store is not built in")?
        .http(&ours_tls_options::OutboundTLSOptions {
            enabled: true,
            ..Default::default()
        })?;
    let client = ours_http::Client::new(tls, Vec::new());
    for url in urls {
        let url = match url.split_once("://") {
            None => format!("http://{url}"),
            Some(("http" | "https", _)) => url.clone(),
            Some((scheme, _)) => return Err(format!("unsupported scheme: {scheme}")),
        };
        let response = client
            .get(
                started.outbound.as_ref(),
                &url,
                &[("User-Agent", ours_http::USER_AGENT)],
            )
            .await?;
        if !(200..300).contains(&response.status) {
            eprintln!("{url}: {} {}", response.status, response.status_text);
        }
        let mut stdout = tokio::io::stdout();
        stdout
            .write_all(&response.body)
            .await
            .map_err(|error| error.to_string())?;
        stdout.flush().await.map_err(|error| error.to_string())?;
    }
    Ok(())
}

async fn connect(started: &Started, address: &str, network: Network) -> Result<(), String> {
    let destination = crate::explain::destination(address)?;
    let metadata = Metadata::new(
        Arc::from("tools"),
        "tools",
        network,
        std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
        destination,
    );
    match network {
        Network::Tcp => {
            let stream = started
                .outbound
                .connect_stream(&metadata)
                .await
                .map_err(|error| format!("connect to server: {error}"))?;
            let (mut reader, mut writer) = tokio::io::split(stream);
            let upload = async {
                tokio::io::copy(&mut tokio::io::stdin(), &mut writer).await?;
                writer.shutdown().await
            };
            let download = async {
                let mut stdout = tokio::io::stdout();
                tokio::io::copy(&mut reader, &mut stdout).await?;
                stdout.flush().await
            };
            let (uploaded, downloaded) = tokio::join!(upload, download);
            downloaded.and(uploaded).map_err(|error| error.to_string())
        }
        Network::Udp => {
            let mut packets = started
                .outbound
                .connect_packet(&metadata)
                .await
                .map_err(|error| format!("connect to server: {error}"))?;
            let mut stdin = tokio::io::stdin();
            let mut stdout = tokio::io::stdout();
            let mut chunk = vec![0; 65_507];
            let mut open = true;
            loop {
                tokio::select! {
                    read = stdin.read(&mut chunk), if open => {
                        let read = read.map_err(|error| error.to_string())?;
                        if read == 0 {
                            open = false;
                            continue;
                        }
                        let mut packet = ours_bufpool::Buf::new(read + ours_bufpool::PACKET_HEADROOM, ours_bufpool::PACKET_HEADROOM);
                        packet.extend_from_slice(&chunk[..read]).map_err(|_| "packet too large".to_string())?;
                        std::future::poll_fn(|cx| packets.poll_send_ready(cx)).await.map_err(|error| error.to_string())?;
                        packets.send(packet, &metadata.destination).map_err(|error| error.to_string())?;
                        std::future::poll_fn(|cx| packets.poll_flush(cx)).await.map_err(|error| error.to_string())?;
                    }
                    reply = std::future::poll_fn(|cx| packets.poll_recv(cx)) => {
                        let (packet, _) = reply.map_err(|error| error.to_string())?;
                        stdout.write_all(&packet).await.map_err(|error| error.to_string())?;
                        stdout.flush().await.map_err(|error| error.to_string())?;
                    }
                    _ = tokio::time::sleep(UDP_LINGER), if !open => return Ok(()),
                }
            }
        }
    }
}
