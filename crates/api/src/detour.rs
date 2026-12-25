//! An inbound's `detour`: what it accepts goes on to another inbound instead of routing.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tracing::error;

use crate::adapter::BoxFuture;
use crate::dispatch::{Connected, Dispatch, Guard, Refused, Release};
use crate::session::Metadata;
use crate::stream::{PacketConn, Stream};

/// How much a request answered through [`Dispatch::connect`] buffers on its way to the detour.
const PIPE: usize = 64 * 1024;

/// `dispatcher` as an inbound with `detour` sees it: unchanged when `detour` is empty.
pub fn detour(dispatcher: Arc<dyn Dispatch>, detour: &str) -> Arc<dyn Dispatch> {
    if detour.is_empty() {
        return dispatcher;
    }
    Arc::new(Detour {
        inner: dispatcher,
        tag: detour.into(),
    })
}

/// Hands every stream and packet flow to the inbound `tag`, as sing-box's router does with
/// `InboundDetour` for streams; sing-box 1.14.4 has no `UDPInjectableInbound` and drops flows.
struct Detour {
    inner: Arc<dyn Dispatch>,
    tag: Arc<str>,
}

impl Detour {
    fn refuse(&self, metadata: &Metadata, error: &io::Error) {
        error!(
            "inbound/{}[{}]: {error}",
            metadata.inbound_type, metadata.inbound
        );
    }
}

impl Dispatch for Detour {
    fn route_stream(&self, stream: Stream, metadata: Metadata) {
        let stream = held(stream, &metadata);
        if let Err(error) = self.inner.inject(&self.tag, stream, metadata.source) {
            self.refuse(&metadata, &error);
        }
    }

    fn route_packet(&self, conn: Box<dyn PacketConn>, metadata: Metadata, _idle: Duration) {
        let conn = match &metadata.learned().access {
            Some(access) => access.packets(conn),
            None => conn,
        };
        if let Err(error) = self.inner.inject_packet(&self.tag, conn, metadata.source) {
            self.refuse(&metadata, &error);
        }
    }

    /// A request its inbound answers itself, such as a plain HTTP proxy request, reaches the
    /// detour as a stream too: one end of a pipe goes there, the inbound writes to the other.
    fn connect(&self, metadata: Metadata) -> BoxFuture<'static, Result<Connected, Refused>> {
        let (near, far) = tokio::io::duplex(PIPE);
        let far = held(Stream::Boxed(Box::new(far)), &metadata);
        let result = match self.inner.inject(&self.tag, far, metadata.source) {
            Ok(()) => Ok(Connected {
                stream: Stream::Boxed(Box::new(near)),
                metadata,
                tracked: Guard::new(Arc::new(Untracked), 0),
            }),
            Err(error) => {
                self.refuse(&metadata, &error);
                Err(Refused::Failed)
            }
        };
        Box::pin(async move { result })
    }

    fn inject(&self, tag: &str, stream: Stream, source: SocketAddr) -> io::Result<()> {
        self.inner.inject(tag, stream, source)
    }

    fn inject_packet(
        &self,
        tag: &str,
        conn: Box<dyn PacketConn>,
        source: SocketAddr,
    ) -> io::Result<()> {
        self.inner.inject_packet(tag, conn, source)
    }
}

/// The detour's inbound knows only its own users: the stream itself ends with the access of the
/// user who opened it here.
fn held(stream: Stream, metadata: &Metadata) -> Stream {
    match &metadata.learned().access {
        Some(access) => Stream::Boxed(access.stream(stream)),
        None => stream,
    }
}

/// The detour's inbound counts the connection once it routes it.
struct Untracked;

impl Release for Untracked {
    fn release(&self, _id: usize) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Default)]
    struct Recorder {
        routed: Mutex<usize>,
        injected: Mutex<Vec<(String, SocketAddr, Stream)>>,
        injected_packets: Mutex<Vec<(String, SocketAddr)>>,
    }

    impl Dispatch for Recorder {
        fn route_stream(&self, _stream: Stream, _metadata: Metadata) {
            *lock(&self.routed) += 1;
        }
        fn route_packet(&self, _conn: Box<dyn PacketConn>, _metadata: Metadata, _idle: Duration) {
            *lock(&self.routed) += 1;
        }
        fn connect(&self, _metadata: Metadata) -> BoxFuture<'static, Result<Connected, Refused>> {
            Box::pin(async { Err(Refused::Failed) })
        }
        fn inject(&self, tag: &str, stream: Stream, source: SocketAddr) -> io::Result<()> {
            if tag == "missing" {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("inbound detour not found: {tag}"),
                ));
            }
            lock(&self.injected).push((tag.to_string(), source, stream));
            Ok(())
        }
        fn inject_packet(
            &self,
            tag: &str,
            _conn: Box<dyn PacketConn>,
            source: SocketAddr,
        ) -> io::Result<()> {
            lock(&self.injected_packets).push((tag.to_string(), source));
            Ok(())
        }
    }

    fn metadata() -> Metadata {
        let destination = crate::Destination::Socket("192.0.2.1:80".parse().unwrap());
        Metadata::new(
            "in".into(),
            "test",
            crate::Network::Tcp,
            "198.51.100.1:5000".parse().unwrap(),
            destination,
        )
    }

    #[test]
    fn without_a_detour_the_dispatcher_is_the_same() {
        let inner: Arc<dyn Dispatch> = Arc::new(Recorder::default());
        assert!(Arc::ptr_eq(&detour(Arc::clone(&inner), ""), &inner));
    }

    #[tokio::test]
    async fn a_stream_goes_to_the_detour_with_its_source() {
        let recorder = Arc::new(Recorder::default());
        let dispatcher = detour(Arc::clone(&recorder) as Arc<dyn Dispatch>, "ss-in");
        let (stream, _peer) = tokio::io::duplex(16);
        dispatcher.route_stream(Stream::Boxed(Box::new(stream)), metadata());
        let injected = lock(&recorder.injected);
        assert_eq!(
            injected
                .iter()
                .map(|(tag, source, _)| (tag.as_str(), *source))
                .collect::<Vec<_>>(),
            [("ss-in", "198.51.100.1:5000".parse().unwrap())]
        );
        assert_eq!(
            *lock(&recorder.routed),
            0,
            "a detoured stream was routed as well"
        );
    }

    #[tokio::test]
    async fn a_stream_in_the_detour_ends_with_its_user_s_access() {
        let recorder = Arc::new(Recorder::default());
        let dispatcher = detour(Arc::clone(&recorder) as Arc<dyn Dispatch>, "ss-in");
        let (stream, mut peer) = tokio::io::duplex(16);
        let access = crate::Access::default();
        let mut metadata = metadata();
        metadata.set_user(None, access.clone());
        dispatcher.route_stream(Stream::Boxed(Box::new(stream)), metadata);
        let (_, _, mut stream) = lock(&recorder.injected).pop().unwrap();
        peer.write_all(b"ping").await.unwrap();
        stream.read_exact(&mut [0; 4]).await.unwrap();
        access.revoke();
        assert!(stream.read(&mut [0; 4]).await.is_err());
    }

    #[test]
    fn a_packet_flow_goes_to_the_detour_with_its_source() {
        struct Silent;
        impl PacketConn for Silent {
            fn poll_recv(
                &mut self,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<io::Result<(ours_bufpool::Buf, crate::Destination)>> {
                std::task::Poll::Pending
            }
            fn poll_send_ready(
                &mut self,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn send(
                &mut self,
                _packet: ours_bufpool::Buf,
                _destination: &crate::Destination,
            ) -> io::Result<()> {
                Ok(())
            }
        }
        let recorder = Arc::new(Recorder::default());
        let dispatcher = detour(Arc::clone(&recorder) as Arc<dyn Dispatch>, "ss-in");
        dispatcher.route_packet(Box::new(Silent), metadata(), Duration::from_secs(1));
        assert_eq!(
            *lock(&recorder.injected_packets),
            [("ss-in".to_string(), "198.51.100.1:5000".parse().unwrap())]
        );
        assert_eq!(
            *lock(&recorder.routed),
            0,
            "a detoured packet flow was routed as well"
        );
    }

    #[tokio::test]
    async fn a_connect_is_piped_to_the_detour() {
        let recorder = Arc::new(Recorder::default());
        let dispatcher = detour(Arc::clone(&recorder) as Arc<dyn Dispatch>, "ss-in");
        let Ok(connected) = dispatcher.connect(metadata()).await else {
            panic!("connect was refused")
        };
        let (_, _, far) = lock(&recorder.injected)
            .pop()
            .expect("nothing was injected");
        let (Stream::Boxed(mut near), Stream::Boxed(mut far)) = (connected.stream, far) else {
            panic!("not a pipe")
        };
        near.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut read = [0u8; 18];
        far.read_exact(&mut read).await.unwrap();
        assert_eq!(&read, b"GET / HTTP/1.1\r\n\r\n");
    }

    #[tokio::test]
    async fn a_missing_detour_refuses_a_connect() {
        let dispatcher = detour(Arc::new(Recorder::default()), "missing");
        assert!(dispatcher.connect(metadata()).await.is_err());
    }
}
