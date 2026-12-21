//! UDP over QUIC datagrams (`sing-quic/hysteria/packet.go`): each flow a session the server
//! numbered, held open by the stream that asked for it.

use ours_quic::udp::{Flow, Sessions};
use ours_quic::{Connection, RecvStream, SendStream};
use tokio::task::JoinHandle;

use crate::protocol::Codec;

/// The stream that asked for a flow, and the task that ends the flow when the peer ends it.
struct Asked {
    stream: SendStream,
    hold: JoinHandle<()>,
}

impl Drop for Asked {
    fn drop(&mut self) {
        self.hold.abort();
        let _ = self.stream.finish();
    }
}

/// A flow that lasts as long as the stream that opened it.
pub(crate) fn flow(
    connection: Connection,
    sessions: Sessions,
    session: u32,
    stream: SendStream,
    mut held: RecvStream,
) -> Flow<Codec> {
    let flow = Flow::new(connection, sessions.clone(), session, false);
    let hold = ours_api::task::spawn(async move {
        let mut buf = [0; 1024];
        while let Ok(Some(_)) = held.read(&mut buf).await {}
        sessions.remove(session);
    });
    flow.holding(Asked { stream, hold })
}
