English | [Русский](../../ru/architecture/libs/tun-sys.md)

# ours-tun-sys

`libs/tun-sys` — the second workspace crate with `unsafe`: TUN device ioctls that are neither in
`nix` nor in `rustix`. It is set up like [`ours-ktls-sys`](ktls-sys.md): its own `[lints]` without `forbid`,
`unsafe_op_in_unsafe_fn = "deny"`, Clippy's `undocumented_unsafe_blocks = "deny"`.

- `open(name, flags)` — open `/dev/net/tun` (non-blocking) and `TUNSETIFF`: a queue of the
  device (`IFF_MULTI_QUEUE`), creating the device with the first one; returns the name.
- `set_offload(fd, TUN_F_*)` — `TUNSETOFFLOAD`.
- `set_vnet_hdr_size(fd, size)` — `TUNSETVNETHDRSZ`.

Reading and writing a queue is the safe `rustix::io::read`/`writev` in the
[`wireguard`](../modules/wireguard.md) module.
