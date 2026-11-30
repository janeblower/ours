//! The `transport` block: each transport module decodes its own kind from the native
//! configuration, protocols take the result from the blocks of the entity they build. Neither
//! names the other; a protocol says what it needs of a transport, a transport what it gives.

use std::sync::Arc;

use ours_api::config::{Blocks, Decoded};
use ours_codec::{Decode, Encode};
use ours_json::Node;

use crate::{ClientTransport, ServerTransport, Setup};

pub const BLOCK: &str = "transport";

/// What a transport carries for the protocol over it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps(u8);

impl Caps {
    /// A byte stream per protocol connection.
    pub const STREAM: Caps = Caps(1);

    pub const fn contains(self, other: Caps) -> bool {
        self.0 & other.0 == other.0
    }
}

type Client = Box<dyn Fn(&Setup) -> Result<Arc<dyn ClientTransport>, String> + Send + Sync>;
type Server = Box<dyn Fn(&Setup) -> Result<Arc<dyn ServerTransport>, String> + Send + Sync>;
/// Builds the client side of a transport from its options.
pub type ClientOf<T> = fn(&T, &Setup) -> Result<Arc<dyn ClientTransport>, String>;
/// Builds the server side of a transport from its options.
pub type ServerOf<T> = fn(&T, &Setup) -> Result<Arc<dyn ServerTransport>, String>;

/// A configured transport: its kind, what it gives, and how to build either side of it for one
/// outbound or inbound.
pub struct Configured {
    kind: &'static str,
    gives: Caps,
    client: Client,
    server: Server,
}

impl Configured {
    pub fn kind(&self) -> &'static str {
        self.kind
    }
}

/// How a transport module turns its options into either side.
pub struct Kind<T> {
    pub name: &'static str,
    pub gives: Caps,
    pub client: ClientOf<T>,
    pub server: ServerOf<T>,
}

/// Decodes the options of `kind` from its node: what a transport module's block decoder does.
pub fn decode<T: Default + Decode + Encode + ours_codec::References + Send + Sync + 'static>(
    node: &Node,
    kind: &Kind<T>,
) -> ours_codec::Result<Decoded> {
    let decoded = Decoded::of::<T>(node)?;
    let options: Arc<T> = decoded.value.downcast().expect("decoded as T");
    let (client, server) = (kind.client, kind.server);
    let client_options = Arc::clone(&options);
    let configured = Configured {
        kind: kind.name,
        gives: kind.gives,
        client: Box::new(move |setup| client(&client_options, setup)),
        server: Box::new(move |setup| server(&options, setup)),
    };
    Ok(Decoded {
        value: Arc::new(configured),
        canonical: decoded.canonical,
        references: decoded.references,
        cold: None,
        written: Vec::new(),
        gives: Vec::new(),
        parts: Vec::new(),
        defaults: Vec::new(),
    })
}

/// The client side of the transport in `blocks`, if the entity has one.
pub fn client(
    blocks: &Blocks,
    setup: &Setup,
    needs: Caps,
) -> Result<Option<Arc<dyn ClientTransport>>, String> {
    match configured(blocks, needs)? {
        Some(configured) => (configured.client)(setup).map(Some),
        None => Ok(None),
    }
}

/// The server side of the transport in `blocks`, if the entity has one.
pub fn server(
    blocks: &Blocks,
    setup: &Setup,
    needs: Caps,
) -> Result<Option<Arc<dyn ServerTransport>>, String> {
    match configured(blocks, needs)? {
        Some(configured) => (configured.server)(setup).map(Some),
        None => Ok(None),
    }
}

fn configured(blocks: &Blocks, needs: Caps) -> Result<Option<&Configured>, String> {
    let Some(configured) = blocks.get::<Configured>(BLOCK) else {
        return Ok(None);
    };
    if !configured.gives.contains(needs) {
        return Err(format!(
            "transport `{}` does not carry what this protocol needs",
            configured.kind
        ));
    }
    Ok(Some(configured))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::Identity;

    #[derive(ours_codec::Options, Clone, Debug, Default, PartialEq)]
    struct Plain {
        path: String,
    }

    const PLAIN: Kind<Plain> = Kind {
        name: "plain",
        gives: Caps::STREAM,
        client: |_, _| Ok(Arc::new(Identity)),
        server: |_, _| Ok(Arc::new(Identity)),
    };
    const NOTHING: Kind<Plain> = Kind {
        gives: Caps(0),
        name: "nothing",
        ..PLAIN
    };

    fn blocks(kind: &Kind<Plain>) -> Blocks {
        let node = ours_json::parse(br#"{"path": "/x"}"#).unwrap();
        let mut blocks = Blocks::default();
        blocks.insert(BLOCK, decode(&node, kind).unwrap());
        blocks
    }

    #[test]
    fn a_transport_is_built_from_its_block_by_what_it_gives() {
        let setup = Setup::default();
        assert!(
            client(&blocks(&PLAIN), &setup, Caps::STREAM)
                .unwrap()
                .is_some()
        );
        assert!(
            server(&Blocks::default(), &setup, Caps::STREAM)
                .unwrap()
                .is_none()
        );
        let error = client(&blocks(&NOTHING), &setup, Caps::STREAM)
            .err()
            .unwrap();
        assert_eq!(
            error,
            "transport `nothing` does not carry what this protocol needs"
        );
        assert_eq!(
            ours_json::to_string_pretty(&blocks(&PLAIN).canonical())
                .split_whitespace()
                .collect::<String>(),
            r#"{"transport":{"path":"/x"}}"#
        );
    }
}
