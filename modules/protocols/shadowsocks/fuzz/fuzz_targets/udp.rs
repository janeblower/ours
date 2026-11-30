//! UDP datagrams sealed the way a client or a server seals them, under fixed keys, then opened.
//! Unharmed they come out exactly; after damage or a cut they are an error, except where the
//! bytes are not authenticated (a multi-user datagram's identity blocks, which the server's own
//! key never reads). A 2022 packet id is accepted once, by the window's own rule.

#![no_main]

use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;
use std::time::Duration;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ours_api::Destination;
use ours_mod_shadowsocks::{
    ClientSession, Method, Opened, Sessions, open_reply, seal_client, seal_server,
};

const METHODS: [(&str, &str); 9] = [
    ("aes-128-gcm", "password"),
    ("chacha20-ietf-poly1305", "password"),
    ("xchacha20-ietf-poly1305", "password"),
    ("aes-256-gcm", "password"),
    ("2022-blake3-aes-128-gcm", "BwcHBwcHBwcHBwcHBwcHBw=="),
    (
        "2022-blake3-aes-256-gcm",
        "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=",
    ),
    (
        "2022-blake3-chacha20-poly1305",
        "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=",
    ),
    (
        "2022-blake3-aes-128-gcm",
        "AQEBAQEBAQEBAQEBAQEBAQ==:AgICAgICAgICAgICAgICAg==",
    ),
    (
        "2022-blake3-aes-256-gcm",
        "CwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCwsLCws=:DAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw=:DQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0=",
    ),
];

/// The ring is 128 blocks of 64 ids and forgets only the oldest block.
const WINDOW: u64 = 127 * 64;

#[derive(Arbitrary, Debug)]
enum Host {
    V4([u8; 4]),
    V6([u8; 16]),
    Domain(Vec<u8>),
}

#[derive(Arbitrary, Debug)]
struct Input {
    method: u8,
    reply: bool,
    host: Host,
    port: u16,
    dns: bool,
    client_session: u64,
    server_session: u64,
    base: u64,
    payload: Vec<u8>,
    damage: Vec<(u16, u8)>,
    cut: Option<u16>,
    later: Vec<(bool, i32)>,
    raw: Vec<u8>,
}

fn destination(input: &Input) -> Destination {
    let port = if input.dns { 53 } else { input.port };
    match &input.host {
        Host::V4(ip) => Destination::Socket((*ip, port).into()),
        // The wire has one form for a mapped address, so it comes back as the v4 one.
        Host::V6(ip) => Destination::Socket((Ipv6Addr::from(*ip).to_canonical(), port).into()),
        Host::Domain(bytes) => {
            let mut name: String = bytes
                .iter()
                .take(255)
                .map(|&b| char::from(b'a' + b % 26))
                .collect();
            if name.is_empty() {
                name.push('a');
            }
            Destination::Domain(name.into(), port)
        }
    }
}

fn sessions(method: &Method) -> Sessions {
    let psk = method.psks().first().map(Vec::as_slice).unwrap_or_default();
    Sessions::new(Duration::from_secs(60), method.udp_block(psk))
}

fn open_with(
    method: &Method,
    identities: usize,
    datagram: &[u8],
    sessions: &Sessions,
) -> std::io::Result<Opened> {
    let psk = method.client_psk();
    if identities == 0 {
        Opened::client(method, psk, datagram, sessions)
    } else {
        Opened::multi(method, psk, identities, datagram, sessions)
    }
}

fn damaged(input: &Input, sealed: &[u8]) -> Vec<u8> {
    let mut out = sealed.to_vec();
    for &(at, xor) in input.damage.iter().take(8) {
        let at = usize::from(at) % out.len();
        out[at] ^= xor;
    }
    if let Some(cut) = input.cut {
        out.truncate(usize::from(cut) % out.len());
    }
    out
}

fn client_side(input: &Input, method: &Method, destination: &Destination) {
    let psk = method.client_psk();
    let identities = method.psks().len().saturating_sub(1);
    let is_2022 = method.is_2022();
    let (id, packet_id) = if is_2022 {
        (input.client_session, input.base)
    } else {
        (0, 0)
    };
    let sealed = seal_client(method, psk, id, packet_id, destination, &input.payload).unwrap();

    let opened = open_with(method, identities, &sealed, &sessions(method))
        .expect("a genuine datagram opens");
    assert_eq!(opened.destination, *destination);
    assert_eq!(opened.payload, input.payload);
    assert_eq!((opened.session_id, opened.packet_id), (id, packet_id));

    let hit = damaged(input, &sealed);
    let unread = 16..16 + 16 * identities;
    let same_len = hit.len() == sealed.len();
    let mut only_unread = true;
    let mut differs = !same_len;
    for (at, (a, b)) in hit.iter().zip(&sealed).enumerate() {
        if a != b {
            differs = true;
            only_unread &= unread.contains(&at);
        }
    }
    let result = open_with(method, identities, &hit, &sessions(method));
    if !differs || (same_len && only_unread) {
        let result = result.expect("bytes the key does not read cannot matter");
        assert_eq!(result.payload, input.payload);
        assert_eq!(result.destination, *destination);
    } else {
        assert!(result.is_err(), "a damaged datagram opened");
    }

    if !is_2022 {
        return;
    }
    let sessions = sessions(method);
    let mut seen: HashMap<u64, (u64, HashSet<u64>)> = HashMap::new();
    let steps = std::iter::once((false, 0)).chain(input.later.iter().copied().take(64));
    for (other, delta) in steps {
        let session = input.client_session ^ u64::from(other);
        let packet_id = (input.base % (1 << 62)).saturating_add_signed(i64::from(delta));
        let datagram = seal_client(method, psk, session, packet_id, destination, b"x").unwrap();
        let state = seen.entry(session).or_default();
        let fresh =
            !state.1.contains(&packet_id) && (packet_id > state.0 || state.0 - packet_id <= WINDOW);
        let got = open_with(method, identities, &datagram, &sessions);
        assert_eq!(
            got.is_ok(),
            fresh,
            "packet {packet_id} of session {session}"
        );
        if fresh {
            state.0 = state.0.max(packet_id);
            state.1.insert(packet_id);
        }
    }
}

fn server_side(input: &Input, method: &Method, destination: &Destination) {
    let psk = method.client_psk();
    let (client, server) = (input.client_session, input.server_session);
    let sealed = seal_server(
        method,
        psk,
        server,
        input.base,
        client,
        destination,
        &input.payload,
    )
    .unwrap();
    let fresh = |local_id| ClientSession {
        local_id,
        ..ClientSession::default()
    };

    let mut session = fresh(client);
    let (from, payload) = open_reply(method, psk, &sealed, &mut session).expect("a genuine reply");
    assert_eq!(from, *destination);
    assert_eq!(payload, input.payload);
    if method.is_2022() {
        assert!(open_reply(method, psk, &sealed, &mut session).is_err());
        assert!(open_reply(method, psk, &sealed, &mut fresh(client ^ 1)).is_err());
    }

    let hit = damaged(input, &sealed);
    let result = open_reply(method, psk, &hit, &mut fresh(client));
    assert_eq!(result.is_ok(), hit == sealed, "a damaged reply");
}

fuzz_target!(|input: Input| {
    let (name, password) = METHODS[usize::from(input.method) % METHODS.len()];
    let method = Method::parse(name, password).expect("a fixed method");
    let destination = destination(&input);
    if !input.reply {
        client_side(&input, &method, &destination);
    } else if method.psks().len() <= 1 {
        server_side(&input, &method, &destination);
    }

    let psk = method.client_psk();
    let _ = Opened::client(&method, psk, &input.raw, &sessions(&method));
    for identities in 1..4 {
        let _ = Opened::multi(&method, psk, identities, &input.raw, &sessions(&method));
    }
    let _ = open_reply(&method, psk, &input.raw, &mut ClientSession::default());
});
