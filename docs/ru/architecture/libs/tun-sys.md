[English](../../../architecture/libs/tun-sys.md) | Русский

# ours-tun-sys

`libs/tun-sys` — второй крейт workspace с `unsafe`: ioctl TUN-устройства, которых нет ни в
`nix`, ни в `rustix`. Устроен как [`ours-ktls-sys`](ktls-sys.md): свои `[lints]` без `forbid`,
`unsafe_op_in_unsafe_fn = "deny"`, Clippy `undocumented_unsafe_blocks = "deny"`.

- `open(name, flags)` — открыть `/dev/net/tun` (неблокирующий) и `TUNSETIFF`: очередь
  устройства (`IFF_MULTI_QUEUE`), создавая его при первой; возвращает имя.
- `set_offload(fd, TUN_F_*)` — `TUNSETOFFLOAD`.
- `set_vnet_hdr_size(fd, size)` — `TUNSETVNETHDRSZ`.

Чтение и запись очереди — безопасный `rustix::io::read`/`writev` в модуле
[`wireguard`](../modules/wireguard.md).
