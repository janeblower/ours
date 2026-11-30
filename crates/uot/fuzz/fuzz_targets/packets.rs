//! Reads what a peer writes after the magic destination, as UoT version 1 or 2: it ends in an
//! error rather than a hang or a panic, no packet is longer than a length field holds or
//! more than was sent, a connected stream names one destination, and what was read is written
//! and read back the same.

#![no_main]

use std::future::poll_fn;

use libfuzzer_sys::fuzz_target;
use ours_api::Destination;
use ours_api::stream::{PacketConn, Stream};
use ours_uot::PacketStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn block_on<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

async fn read_all(conn: &mut PacketStream) -> Vec<(Vec<u8>, Destination)> {
    let mut packets = Vec::new();
    while let Ok((packet, destination)) = poll_fn(|cx| conn.poll_recv(cx)).await {
        packets.push((packet.to_vec(), destination));
    }
    packets
}

fuzz_target!(|data: &[u8]| {
    let Some((&first, data)) = data.split_first() else {
        return;
    };
    let version = 1 + (first & 1);
    block_on(async {
        let (near, mut far) = tokio::io::duplex(1 << 20);
        far.write_all(data).await.unwrap();
        far.shutdown().await.unwrap();
        let Ok(mut conn) = PacketStream::server(Stream::Boxed(Box::new(near)), version).await
        else {
            return;
        };
        let connected = version == 2 && data[0] == 1;
        let packets = read_all(&mut conn).await;
        let total: usize = packets.iter().map(|(packet, _)| packet.len()).sum();
        assert!(total <= data.len());
        assert!(
            packets
                .iter()
                .all(|(packet, _)| packet.len() <= usize::from(u16::MAX))
        );
        if connected {
            assert!(packets.windows(2).all(|pair| pair[0].1 == pair[1].1));
            return;
        }

        let (near, mut far) = tokio::io::duplex(1 << 22);
        let mut writer = PacketStream::new(Stream::Boxed(Box::new(near)));
        for (packet, destination) in &packets {
            let mut buf = ours_bufpool::packet_buf(packet.len());
            buf.extend_from_slice(packet).unwrap();
            writer
                .send(buf, destination)
                .unwrap_or_else(|error| panic!("{destination:?}: {error}"));
        }
        poll_fn(|cx| writer.poll_flush(cx)).await.unwrap();
        drop(writer);
        let mut written = Vec::new();
        far.read_to_end(&mut written).await.unwrap();

        let (near, mut far) = tokio::io::duplex(1 << 22);
        far.write_all(&written).await.unwrap();
        far.shutdown().await.unwrap();
        let mut again = PacketStream::server(Stream::Boxed(Box::new(near)), 1)
            .await
            .unwrap();
        assert_eq!(read_all(&mut again).await, packets);
    });
});
