//! QUIC endpoints of the proxy protocols (hysteria, hysteria2, tuic): the UDP socket a connection
//! runs on, through this proxy's dialer and under a protocol's obfuscation, and the listener an
//! inbound accepts on.

/// Client connections kept per runtime thread, a stream taking the one with the fewest. quinn keeps each
/// connection's state behind one lock, so one connection runs on one core at a time: several let
/// the server's shards and the client's thread overlap their work, as a single one cannot.
pub const CONNECTIONS_PER_THREAD: usize = 2;

pub mod chrome;
pub mod go;
pub mod pool;
pub mod server;
pub mod socket;
pub mod tls;
pub mod udp;

mod endpoint;
mod stream;

pub use endpoint::{
    Dialed, client_config, connect, connect_early, connect_on, dial, hopping, listen, parse_ports,
    server_config, server_name, transport,
};
pub use ours_runtime::quic_budget::QuicWindowBudget;
pub use stream::{Held, Load, counted, stream};

/// The QUIC window budget of the instance whose configuration `services` belong to.
pub fn window_budget(services: &ours_api::Services) -> std::sync::Arc<QuicWindowBudget> {
    ours_runtime::quic_budget::of(services)
}

/// A connection, its streams and configuration, by this crate's names: quinn is the workspace's
/// fork, and only this crate and `ours-quinn-ext` depend on it.
pub use quinn::{
    ClientConfig, Connection, ConnectionError, Endpoint, EndpointConfig, IdleTimeout, ReadError,
    ReadToEndError, RecvStream, SendDatagramError, SendStream, ServerConfig, TransportConfig,
    TransportErrorCode, VarInt, WriteError, ZeroRttAccepted,
};

/// The congestion controllers a protocol starts its connections with.
pub mod congestion {
    pub use quinn::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
}

/// Handshakes an accept loop runs at once without `max_handshakes`: quic-go's
/// `MaxHandshakes`, past half of which it, too, asks an unvalidated client to retry.
const MAX_HANDSHAKES: usize = 256;

/// Accepts the connections of an inbound's `endpoint`: each handshake gets `timeout` on a task of
/// its own, a failed one is logged as refused under `name`, and an established one goes to
/// `serve` with the client's address. Past half of `max_handshakes` in progress, a client whose
/// address is not validated gets a stateless Retry; at the limit, a refusal.
pub async fn accept<S, F>(
    endpoint: Endpoint,
    name: String,
    timeout: std::time::Duration,
    max_handshakes: Option<usize>,
    serve: S,
) where
    S: Fn(Connection, std::net::SocketAddr) -> F + Clone + Send + 'static,
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let name: std::sync::Arc<str> = name.into();
    let limit = max_handshakes.unwrap_or(MAX_HANDSHAKES);
    let handshakes = std::sync::Arc::new(tokio::sync::Semaphore::new(limit));
    while let Some(incoming) = endpoint.accept().await {
        let Ok(permit) = std::sync::Arc::clone(&handshakes).try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        if handshakes.available_permits() < limit / 2
            && !incoming.remote_address_validated()
            && incoming.may_retry()
        {
            let _ = incoming.retry();
            continue;
        }
        let (name, serve) = (std::sync::Arc::clone(&name), serve.clone());
        ours_runtime::balance::spawn(async move {
            let source = ours_api::session::unmap(incoming.remote_address());
            let handshake = tokio::time::timeout(timeout, incoming).await;
            drop(permit);
            match handshake {
                Ok(Ok(connection)) => serve(connection, source).await,
                Ok(Err(error)) => ours_runtime::listen::refused(&name, source, &error),
                Err(_) => ours_runtime::listen::refused(&name, source, &"handshake timed out"),
            }
        });
    }
}

/// The user as an inbound's log line names it, ahead of what the line says.
pub fn user_label(user: &str) -> String {
    match user {
        "" => String::new(),
        user => format!("[{user}] "),
    }
}
