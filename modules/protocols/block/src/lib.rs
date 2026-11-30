//! The `block` outbound: every connection to it fails.

use std::io;
use std::sync::Arc;

use ours_api::{BoxFuture, Metadata, Outbound, PacketConn, Stream};
use ours_config::options::StubOptions;

pub struct BlockOutbound {
    tag: String,
}

pub fn build(tag: &str, _options: &StubOptions) -> Result<Arc<dyn Outbound>, String> {
    Ok(Arc::new(BlockOutbound {
        tag: tag.to_string(),
    }))
}

fn blocked() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionRefused, "blocked")
}

impl Outbound for BlockOutbound {
    fn kind(&self) -> &'static str {
        "block"
    }

    fn tag(&self) -> &str {
        &self.tag
    }

    fn connect_stream<'a>(&'a self, _metadata: &'a Metadata) -> BoxFuture<'a, io::Result<Stream>> {
        Box::pin(async { Err(blocked()) })
    }

    fn connect_packet<'a>(
        &'a self,
        _metadata: &'a Metadata,
    ) -> BoxFuture<'a, io::Result<Box<dyn PacketConn>>> {
        Box::pin(async { Err(blocked()) })
    }
}

pub const MODULE: ours_api::Module = ours_api::Module {
    name: "block",
    requires: &[],
    provides: &[ours_api::Provide::Outbound {
        key: "block",
        decode: ours_config::dialer::<ours_config::options::StubOptions>,
        build: |tag, blocks, _cx| build(tag, blocks.protocol()?),
    }],
};
