//! QUIC connections that look like quic-go's (sing-box's and Xray's QUIC): Go's TLS hello from
//! `ours-tls13`, and the transport parameters, connection IDs, packet sizes and Initial packets
//! of quic-go v0.61.

use std::sync::Arc;

use getrandom::SysRng;
use quinn::{ConnectionId, EndpointConfig, TransportConfig};
use rand_core::{Rng, UnwrapErr};

/// quic-go's `InitialPacketSize`: the datagrams of the handshake, and the least it sends.
pub const PACKET_SIZE: u16 = 1280;
/// quic-go's `MaxPacketBufferSize`, what it is willing to receive.
const MAX_UDP_PAYLOAD_SIZE: u16 = 1452;
/// quic-go's `DefaultConnectionIDLength`, of a server's connection IDs; a client that dials alone
/// takes none.
const SERVER_CID_LEN: usize = 4;

/// The endpoint of a client, `server` false, or of a server.
pub fn endpoint_config(server: bool) -> EndpointConfig {
    let mut config = EndpointConfig::default();
    let length = if server { SERVER_CID_LEN } else { 0 };
    config.cid_generator(move || Box::new(quinn_proto::RandomConnectionIdGenerator::new(length)));
    config
        .max_udp_payload_size(MAX_UDP_PAYLOAD_SIZE)
        .expect("in range");
    config.grease_quic_bit(false);
    config
}

/// quic-go's packets and transport parameters over what `config` holds.
pub fn transport(config: &mut TransportConfig) {
    config.quic_go(true);
    config.initial_mtu(PACKET_SIZE);
    config.min_mtu(PACKET_SIZE);
}

/// A client's configuration with Go's TLS, sending `sni` in its hello if any, and a first
/// destination connection ID of quic-go's random length.
pub fn client_config(
    tls: Arc<ours_tls13::Config>,
    sni: bool,
    transport: Arc<TransportConfig>,
) -> quinn::ClientConfig {
    let mut config = quinn::ClientConfig::new(Arc::new(crate::chrome::OwnTls {
        tls,
        sni,
        parameters: <[u8]>::to_vec,
    }));
    config.transport_config(transport);
    config.initial_dst_cid_provider(Arc::new(initial_dst_cid));
    config
}

/// `GenerateConnectionIDForInitial`: 8 to 20 random bytes.
fn initial_dst_cid() -> ConnectionId {
    let mut id = [0; 21];
    UnwrapErr(SysRng).fill_bytes(&mut id);
    let length = 8 + usize::from(id[0]) % 13;
    ConnectionId::new(&id[1..=length])
}
