English | [Русский](../../ru/architecture/libs/ntp-wire.md)

# ours-ntp-wire

`libs/ntp-wire` — the SNTP packet, what an exchange with a server says about its clock, and the process
time derived from it.

## Design

A port of `common/ntp/message.go` from sing (RFC 5905):

- `NtpTime` — 64-bit fixed-point time, seconds since 1900 (`from_time`).
- `Message` — the packet: `request`, `encode`, `decode`, `stamp`, `transmit_time`; `Leap`.
- `Response::validate`/`answers` — a response is usable only if it is fresh and close to its
  reference clock; `ClockError` — why not.
- `ClockOffset` — the offset and delay computed from the four timestamps; `apply` — to a time.
- `exchange` — one "request → response → offset" exchange over the given socket.
- `clock` — the process time (`now`, `unix_seconds`): the system time with the offset last
  set by the `ntp` service (`set_offset`), like sing's `ntp.TimeFuncFromContext`. One per process:
  one configuration runs at a time. It is read by certificate verification (`ours-tls13`, `ours-mod-tls`),
  REALITY and Shadowsocks 2022; on 32-bit MIPS — through `ours-atomic64`.
The socket and dialing are not here: the module provides them.

## Who uses it

`ours-mod-ntp` (`modules/system/ntp`), which re-exports it as `ours_mod_ntp::Message` and so on,
and sets the `clock` offset; `ours-tls13`, `ours-mod-tls`, `ours-mod-shadowsocks` read `clock`.

## Specifics

Depends only on `ours-atomic64`.

## Tests

Unit tests in `src/lib.rs`, `src/clock.rs`; a scenario with a time server —
`modules/system/ntp/tests/instance.rs`, the process time derived from it — `tests/clock.rs` there.
