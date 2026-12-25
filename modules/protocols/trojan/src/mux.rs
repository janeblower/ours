//! Trojan-go's multiplexing (`transport/trojan/mux.go` in sing-box 1.14.4): command 0x7f turns
//! the connection into an smux session without keepalive, whose every stream starts with a
//! command and a destination.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ours_api::mux::SessionServer;
use ours_api::{Access, Destination, Dispatch, Metadata, Network, Stream};
use ours_wire::addr::Variant;
use tokio::io::AsyncReadExt;
use tracing::{error, info};

use crate::conn::{Conn, into_stream};
use crate::protocol::{COMMAND_TCP, COMMAND_UDP, address_error};

const TYPE: &str = "trojan";

/// How long a stream has to name its destination, as a connection has for its first request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// The smux server of this build, if it has one.
pub(crate) fn server(services: &ours_api::Services) -> Option<SessionServer> {
    services
        .get::<ours_api::Extensions>()?
        .get::<ours_api::mux::Sessions>("mux", "smux-server")?
        .server
}

pub(crate) struct Router {
    pub dispatcher: Arc<dyn Dispatch>,
    pub tag: Arc<str>,
    pub user: Option<Arc<str>>,
    pub access: Access,
    pub source: SocketAddr,
    pub udp_timeout: Duration,
}

pub(crate) async fn serve(server: SessionServer, conn: Stream, router: Router) -> io::Result<()> {
    let session = server(conn)?;
    let router = Arc::new(router);
    loop {
        let stream = session.accept().await?;
        let router = Arc::clone(&router);
        ours_api::task::spawn_isolated(async move {
            if let Err(error) = serve_stream(stream, &router).await {
                error!(
                    "inbound/{TYPE}[{}]: process trojan-go multiplex connection: {error}",
                    router.tag
                );
            }
        });
    }
}

async fn serve_stream(mut stream: Stream, router: &Router) -> io::Result<()> {
    let (command, destination, pending) =
        tokio::time::timeout(REQUEST_TIMEOUT, read_head(&mut stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no stream request in time"))??;
    let network = match command {
        COMMAND_TCP => Network::Tcp,
        COMMAND_UDP => Network::Udp,
        command => {
            return Err(crate::protocol::invalid(format!(
                "unknown command {command}"
            )));
        }
    };
    let mut metadata = Metadata::new(
        Arc::clone(&router.tag),
        TYPE,
        network,
        router.source,
        destination.clone(),
    );
    metadata.set_user(router.user.clone(), router.access.clone());
    let conn = match stream {
        Stream::Boxed(stream) => Conn::Other(stream),
        stream => Conn::Transport(stream),
    };
    if network == Network::Tcp {
        info!(
            "inbound/{TYPE}[{}]: inbound multiplex connection to {destination}",
            router.tag
        );
        router
            .dispatcher
            .route_stream(into_stream(conn, pending), metadata);
    } else {
        info!(
            "inbound/{TYPE}[{}]: inbound multiplex packet connection to {destination}",
            router.tag
        );
        router.dispatcher.route_packet(
            Box::new(crate::udp::server(conn, pending)),
            metadata,
            router.udp_timeout,
        );
    }
    Ok(())
}

/// Reads the command and destination a stream starts with; gives what came after them too.
async fn read_head(stream: &mut Stream) -> io::Result<(u8, Destination, Vec<u8>)> {
    let mut head = Vec::with_capacity(64);
    let (command, destination, used) = loop {
        let mut chunk = [0u8; 512];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        head.extend_from_slice(&chunk[..read]);
        if let Some((destination, used)) = Destination::read(Variant::SING, &head[1..])
            .map_err(|error| crate::protocol::invalid(address_error(error)))?
        {
            break (head[0], destination, used + 1);
        }
        if head.len() > 1 + 1 + 1 + 255 + 2 {
            return Err(crate::protocol::invalid("destination too long"));
        }
    };
    let pending = head.split_off(used);
    Ok((command, destination, pending))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ours_api::Access;

    #[tokio::test(start_paused = true)]
    async fn a_stream_that_sends_no_head_is_given_up() {
        let (_client, server) = tokio::io::duplex(64);
        let router = super::Router {
            dispatcher: Arc::new(ours_testkit::Recorder::new().0),
            tag: "in".into(),
            user: None,
            access: Access::default(),
            source: "192.0.2.1:1000".parse().unwrap(),
            udp_timeout: std::time::Duration::from_secs(60),
        };
        let stream = ours_api::Stream::Boxed(Box::new(server));
        let error = tokio::time::timeout(
            2 * super::REQUEST_TIMEOUT,
            super::serve_stream(stream, &router),
        )
        .await
        .expect("a silent stream is not served forever")
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut, "{error}");
    }

    #[test]
    fn the_smux_server_is_the_mux_module_s() {
        let mut services = ours_api::Services::new();
        services.insert(Arc::new(ours_api::Extensions::new(&[])));
        assert!(super::server(&services).is_none());
        services.insert(Arc::new(ours_api::Extensions::new(&[
            &ours_mod_mux::MODULE,
        ])));
        assert!(super::server(&services).is_some());
    }
}
