English | [Русский](../../ru/architecture/libs/wireguard.md)

# ours-wireguard

`libs/wireguard` — the WireGuard protocol without I/O: what the
[`wireguard`](../modules/wireguard.md) module runs in its data path. `#![forbid(unsafe_code)]`.

## Modules

| File | What |
|---|---|
| `crypto.rs` | BLAKE2s (`HASH`, keyed `MAC`), HMAC-BLAKE2s and `KDF1..3`, ChaCha20-Poly1305 (`ring`), XChaCha20-Poly1305 for the cookie, TAI64N with the low 24 bits of nanoseconds zeroed, as in wireguard-go and the kernel |
| `noise.rs` | Noise IKpsk2: `initiate`, `receive_initiation`, `respond`, `receive_response`; `StaticKeys`, `PeerKeys` (the DH of the static keys is computed once), `Session` |
| `cookie.rs` | MAC1/MAC2, the responder's `Checker` (the secret changes every 2 minutes, cookie reply), the initiator's `Jar` |
| `replay.rs` | the RFC 6479 counter window of 8128 bits, as in wireguard-go |
| `session.rs` | `Keypair`: seal/open a transport message in place, the send counter (`reserve` — consecutive for a batch), the receive window |
| `allowed_ips.rs` | cryptokey routing: a binary prefix tree per family, the longest prefix |
| `device.rs` | `Device`: peers, the index table, handshakes, previous/current/next rotation, roaming, the section 6 timers (`tick` → `Action`; `Timings` — their values, ranges in AmneziaWG 3), the peer's window for AmneziaWG padding |
| `offload.rs` | the virtio header, `split` of a TSO/USO super-packet into segments with checksums, `Coalescer` — merging TCP segments into a super-packet for writing to TUN |
| `ext.rs` | the extension points `Wire` (the on-the-wire look) and `Negotiation` (AEAD negotiation) with the defaults of plain WireGuard |
| `ciphers.rs` | negotiating the transport AEAD (ChaCha20-Poly1305, AES-GCM-128, AES-GCM-256) as a `Negotiation`, following janeblower/amneziawg-go `feat/aes-gcm`; `aes_accelerated` and the default derived from it |
| `awg.rs` | AmneziaWG 3.1 as a `Wire`: `Params` (Jc/Jmin/Jmax, S1–S4, the H1–H4 ranges, I1–I5, the header protection key, `content_padding_addition`, `random_trailers`, `disable_cookies`) with amneziawg-go's checks, `Signature` (the I1–I5 tags and which of them the kernel module will not take) |
| `range.rs` | `Range` — a number or an `N-M` range (timers, AmneziaWG message types), a per-thread ChaCha20 random stream for picking from ranges and random bytes per packet |
| `keys.rs` | keys in base64 |

## Features

`awg` (`awg.rs`) and `ciphers` (`ciphers.rs`), both in `default`. Without them only `Plain` and
`Vanilla` from `ext.rs` remain; the data path of plain WireGuard does not depend on them. The dependency in the
workspace is declared with `default-features = false`: the `wireguard` module enables them.

## Concurrency

`Device` is shared by the shards. The hot path has no shared lock: the peer's current session is an
`ArcSwapOption<Keypair>`, the send counter is atomic, the receive window is the session's own mutex
(one shard per peer), the timers are atomic timestamps. The handshake state is the peer's mutex.

## Dependencies

`ring`, `x25519-dalek`, `blake2`, `chacha20poly1305` (only XChaCha for the cookie), `chacha20`
(header protection and the AmneziaWG random stream), `rand_core` + `getrandom`,
`zeroize`, `arc-swap`, `base64`.

## Tests

`cargo test -p ours-wireguard`: the handshake and sessions in both directions, a repeated initiation, cookies under
load, session rotation without losses, the replay window, the prefix tree, `split`/`Coalescer` with
checksum verification; AmneziaWG — amneziawg-go datagrams with header protection, tags,
checks, the padding window.
