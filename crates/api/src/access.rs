//! A user's access to an inbound: everything the user opened holds it, and a reload that removes
//! or changes the user revokes it.

use std::collections::{HashMap, HashSet};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use ours_bufpool::Buf;
use ours_codec::Encode;
use ours_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;

use crate::adapter::BoxFuture;
use crate::lock;
use crate::services::Services;
use crate::session::Destination;
use crate::stream::{AsyncStream, PacketConn};

/// Held by the connections of one user and by the sessions that carry many of them.
#[derive(Clone, Debug, Default)]
pub struct Access(watch::Sender<bool>);

impl Access {
    pub fn revoke(&self) {
        self.0.send_replace(true);
    }

    pub fn is_revoked(&self) -> bool {
        *self.0.borrow()
    }

    /// Resolves once the access is revoked.
    pub fn revoked(&self) -> BoxFuture<'static, ()> {
        let mut revoked = self.0.subscribe();
        let held = self.clone();
        Box::pin(async move {
            let _held = held;
            let _ = revoked.wait_for(|revoked| *revoked).await;
        })
    }

    /// `stream`, which fails from the moment the access is revoked: with it ends the session it
    /// carries, however many tasks serve that.
    pub fn stream(&self, stream: impl AsyncStream + 'static) -> Box<dyn AsyncStream> {
        Box::new(self.guard(stream))
    }

    /// `conn`, which fails from the moment the access is revoked.
    pub fn packets(&self, conn: Box<dyn PacketConn>) -> Box<dyn PacketConn> {
        Box::new(self.guard(conn))
    }

    fn guard<T>(&self, inner: T) -> Guarded<T> {
        Guarded {
            inner,
            access: self.clone(),
            revoked: self.revoked(),
        }
    }
}

struct Guarded<T> {
    inner: T,
    access: Access,
    revoked: BoxFuture<'static, ()>,
}

impl<T> Guarded<T> {
    fn check(&self) -> io::Result<()> {
        match self.access.is_revoked() {
            true => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "the user was removed or changed",
            )),
            false => Ok(()),
        }
    }

    /// As [`check`](Self::check), waking the reader when the access is revoked.
    fn poll_check(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        self.check()?;
        let _ = self.revoked.as_mut().poll(cx);
        self.check()
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Guarded<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_check(cx)?;
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Guarded<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check()?;
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.check()?;
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl PacketConn for Guarded<Box<dyn PacketConn>> {
    fn enable_batching(&mut self) {
        self.inner.enable_batching();
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
        self.poll_check(cx)?;
        self.inner.poll_recv(cx)
    }

    fn poll_send_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_send_ready(cx)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_flush(cx)
    }

    fn send(&mut self, packet: Buf, destination: &Destination) -> io::Result<()> {
        self.check()?;
        self.inner.send(packet, destination)
    }
}

/// An inbound's user as its configuration writes it: the inbound's tag and the whole entry, so a
/// user with anything changed is another one.
pub type UserKey = (String, String);

pub fn user_key(tag: &str, user: &Value) -> UserKey {
    let mut entry = String::new();
    ours_json::write_compact(&mut entry, user);
    (tag.to_string(), entry)
}

/// The accesses of every inbound's users across reloads: an inbound built in place of a running
/// one finds here what the connections of the running one hold.
#[derive(Default)]
pub struct Accesses(Mutex<HashMap<UserKey, Access>>);

impl Accesses {
    /// Revokes the access of every user but `current`.
    pub fn retain(&self, current: &HashSet<UserKey>) {
        lock(&self.0).retain(|user, access| {
            let kept = current.contains(user);
            if !kept {
                access.revoke();
            }
            kept
        });
    }
}

/// Where one inbound finds its users' accesses.
#[derive(Clone)]
pub struct InboundAccess {
    tag: Arc<str>,
    accesses: Arc<Accesses>,
}

impl InboundAccess {
    pub fn new(tag: &str, services: &Services) -> InboundAccess {
        InboundAccess {
            tag: tag.into(),
            accesses: services.get().unwrap_or_default(),
        }
    }

    pub fn of(&self, user: &impl Encode) -> Access {
        lock(&self.accesses.0)
            .entry(user_key(&self.tag, &user.encode()))
            .or_default()
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn user(name: &str) -> String {
        name.to_string()
    }

    #[test]
    fn a_user_left_out_loses_access_and_comes_back_with_another() {
        let services = Services::of(Arc::new(Accesses::default()));
        let accesses: Arc<Accesses> = services.get().unwrap();
        let running = InboundAccess::new("in", &services);
        let (alice, bob) = (running.of(&user("alice")), running.of(&user("bob")));
        let successor = InboundAccess::new("in", &services).of(&user("bob"));
        accesses.retain(&HashSet::from([user_key("in", &user("bob").encode())]));
        assert!(alice.is_revoked());
        assert!(!bob.is_revoked() && !successor.is_revoked());
        assert!(!running.of(&user("alice")).is_revoked());
        accesses.retain(&HashSet::new());
        assert!(bob.is_revoked() && successor.is_revoked());
    }

    #[tokio::test]
    async fn revoking_wakes_the_reader_and_fails_the_writer() {
        let access = Access::default();
        let (near, mut far) = tokio::io::duplex(64);
        let (mut reader, mut writer) = tokio::io::split(access.stream(near));
        writer.write_all(b"ping").await.unwrap();
        far.read_exact(&mut [0; 4]).await.unwrap();
        let reading = crate::task::spawn(async move { reader.read(&mut [0; 1]).await });
        tokio::task::yield_now().await;
        access.revoke();
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), reading)
            .await
            .expect("the reader wakes")
            .unwrap();
        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        assert!(writer.write_all(b"late").await.is_err());
    }

    /// Sends into `sent` and receives nothing.
    struct Quiet(Arc<Mutex<usize>>);

    impl PacketConn for Quiet {
        fn poll_recv(&mut self, _: &mut Context<'_>) -> Poll<io::Result<(Buf, Destination)>> {
            Poll::Pending
        }

        fn poll_send_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn send(&mut self, _: Buf, _: &Destination) -> io::Result<()> {
            *lock(&self.0) += 1;
            Ok(())
        }
    }

    #[tokio::test]
    async fn revoking_wakes_the_reader_of_packets_and_sends_no_more() {
        let access = Access::default();
        let sent = Arc::new(Mutex::new(0));
        let mut reader = access.packets(Box::new(Quiet(Arc::clone(&sent))));
        let mut writer = access.packets(Box::new(Quiet(Arc::clone(&sent))));
        let to = Destination::Socket("192.0.2.1:53".parse().unwrap());
        writer.send(ours_bufpool::packet_buf(1), &to).unwrap();
        let reading = crate::task::spawn(async move {
            std::future::poll_fn(|cx| reader.poll_recv(cx))
                .await
                .map(drop)
        });
        tokio::task::yield_now().await;
        access.revoke();
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), reading)
            .await
            .expect("the reader wakes")
            .unwrap();
        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        assert!(writer.send(ours_bufpool::packet_buf(1), &to).is_err());
        assert_eq!(*lock(&sent), 1, "a packet went out after the user was gone");
    }
}
