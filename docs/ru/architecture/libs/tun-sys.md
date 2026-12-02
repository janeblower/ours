[English](../../../architecture/libs/tun-sys.md) | Русский

# ours-tun-sys

`libs/tun-sys` — крейт workspace с `unsafe`: ioctl TUN-устройства, которых нет ни в
`rustix`, ни в `socket2`. У него свои `[lints]` без `forbid` (см. [`unsafe`](README.md#unsafe)).

- `open(name, flags)` — открыть `/dev/net/tun` (неблокирующий) и `TUNSETIFF`: очередь
  устройства (`IFF_MULTI_QUEUE`), создавая его при первой; возвращает имя.
- `set_offload(fd, TUN_F_*)` — `TUNSETOFFLOAD`.
- `set_vnet_hdr_size(fd, size)` — `TUNSETVNETHDRSZ`.

Чтение и запись очереди — безопасный `rustix::io::read`/`writev` в модулях
[`tun`](../modules/tun.md) и [`wireguard`](../modules/wireguard.md).
