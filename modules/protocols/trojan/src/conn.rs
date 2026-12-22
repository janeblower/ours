//! What Trojan runs over, and the wrapper an inbound hands the relay: the request is read before
//! anything else, and what was read past it goes back out to the relay first.

use std::io;

use ours_api::Stream;
use ours_api::stream::Prefixed;
pub(crate) use ours_proto::carrier::Conn;
use tokio::io::AsyncReadExt;

/// `conn` as a core stream, carrying `pending` first.
pub(crate) fn into_stream(conn: Conn, pending: Vec<u8>) -> Stream {
    if pending.is_empty() {
        return conn.into_stream();
    }
    Stream::Spliced(Box::new(Prefixed::new(pending, conn.into_stream())))
}

/// Reads the request off `conn`, after `data` was read off it already, up to `max` bytes; gives
/// back what came after it.
pub(crate) async fn read_request_after(
    conn: &mut Conn,
    mut data: Vec<u8>,
    max: usize,
) -> io::Result<(crate::protocol::Request, Vec<u8>)> {
    let mut chunk = vec![0u8; 4096];
    loop {
        if !data.is_empty() {
            if let Some((request, used)) =
                crate::protocol::read_request(&data).map_err(crate::protocol::invalid)?
            {
                return Ok((request, data.split_off(used)));
            }
            if data.len() > max {
                return Err(crate::protocol::invalid("request too long"));
            }
        }
        let read = conn.read(&mut chunk).await?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        data.extend_from_slice(&chunk[..read]);
    }
}
