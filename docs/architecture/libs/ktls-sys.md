English | [Русский](../../ru/architecture/libs/ktls-sys.md)

# ours-ktls-sys

`libs/ktls-sys` — the only workspace crate with `unsafe`: kernel TLS system calls that
are neither in `nix` nor in `rustix`.

## What it does

- `set_keys` — hand the kernel the TLS 1.3 keys (`kernel_tx`/`kernel_rx`) for the cipher `Cipher`.
- `send_record` — send a record of a type other than application data (alert, handshake —
  for example, `KeyUpdate`) through `sendmsg` with the control message `TLS_SET_RECORD_TYPE`.
- `supports_key_update` — whether the kernel can accept new keys: decided by its own
  notion of the TLS version (key updates in kTLS exist since Linux 6.14).

Everything else (the `tls` ULP, receiving, splice) is done by [`ours-tls13`](tls13.md) through the safe
`nix`/`rustix`.

## Why a separate crate

The workspace has `unsafe_code = "forbid"`. The call that cannot be done without it is moved into the smallest
crate, and the crate has its own `[lints]` instead of `workspace = true`:

```toml
[lints.rust]
unsafe_op_in_unsafe_fn = "deny"

[lints.clippy]
all = { level = "warn", priority = -1 }
undocumented_unsafe_blocks = "deny"
```

Every `unsafe` block must have a `// SAFETY:` comment.

## Who uses it

`ours-tls13` (the `ktls` feature, an optional dependency). As a dev dependency — the tests of
`ours-mod-tls` and `ours-mod-vless`.

## Specifics

- The only dependency is `libc`.
- It takes the kernel version for `supports_key_update` from `uname`.
- Works only on Linux; when kTLS is unavailable, the decision to stay in userspace TLS
  is made by `ours-tls13`, not by this crate.

## Tests

None of its own; kTLS is checked by `modules/system/tls/tests/ktls.rs` and the VLESS/HTTP tests, partly
`#[ignore]` (they need the `tls` module and a kernel with key updates).
