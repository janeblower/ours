[English](../../../architecture/modules/tun.md) | Русский

# `tun`

Inbound `tun`: TUN-устройство Linux с системным стеком, `auto_route` и `auto_redirect` в объёме
sing-box 1.14 (sing-tun: `tun_linux.go`, `stack_system.go`, `redirect_nftables*.go`).

| | |
|---|---|
| Крейт | `ours-mod-tun`, `modules/protocols/tun` |
| Feature бинарника | `tun` |
| Features крейта | нет |

## `requires`

Ничего.

## `provides`

- `Provide::Inbound { key: "tun", decode: config::decode }` — свой декодер: UDP NAT — блок
  `nat`, из `listener` берётся только `udp.timeout`; удалённые в sing-box поля и поля Android
  отвергаются с подсказкой.
- `Provide::Check(config::check)` — `auto_redirect` не более чем у одного входа, не вместе с
  `auto_nft` и без `dial.fwmark` у выходов. `route.default_mark` проверяется при сборке.
- `Provide::Schema { name: "inbounds.tun" }`.

Синтаксис: [`tun`](../../usage/protocols/tun.md).

## Зависимости

`ours-tun-sys` (ioctl устройства), `ours-net-info` (rtnetlink: адреса, маршруты, `ip rule`;
nf_tables), `ours-net-sys` (`SO_ORIGINAL_DST`, сокеты), `ours-relay` (`UdpNat`), `ours-api`,
`ours-codec`, `ours-json`, `ours-bufpool`.

## Устройство

- `src/settings.rs` — `Settings`: проверенные поля, значения по умолчанию sing-tun (таблица
  `2022`, правила с `9000`, метки `0x2023`/`0x2024`), адрес DNS по умолчанию, диапазоны uid,
  которые маршрутизация пропускает (`ExcludedRanges`).
- `src/lib.rs` — `Tun`: первый `start` создаёт устройство (`IFF_MULTI_QUEUE`), слушатели стека,
  маршрутизацию и `auto_redirect`; каждый шард читает свою очередь. Маршрутизацию устройства
  держит один вход: при reload преемник открывает то же устройство и забирает её, а
  заменённый вход её не снимает (`owners`). `own_mark` — метка сокетов экземпляра для
  `auto_redirect`, бинарник ставит её через `Instance::own_mark`. Владельцы — одни на процесс:
  таблица и правила принадлежат хосту.
- `src/stack.rs` — системный стек: TCP переписывается на слушатель ядра на адресе устройства
  с адреса, следующего за ним, и обратно (`src/nat.rs` — таблица портов; запись живёт
  `udp_timeout` без пакетов, а после RST или FIN с обеих сторон — 10 с, как в sing-tun); UDP читается из
  устройства в `UdpNat`, ответы собираются в пакеты (`src/packet.rs`); ICMP echo отвечается
  на месте; соединения к `loopback_address` возвращаются отправителю. DNS к адресам устройства
  помечается протоколом `dns`, диспетчер отвечает на него как `hijack-dns` до правил.
- `src/route.rs` — маршруты таблицы (`BuildAutoRouteRanges`, вычитание `route_exclude_address`)
  и правила `ip rule` в порядке sing-tun; при старте снимаются правила, оставленные на тех же
  приоритетах прошлым процессом.
- `src/redirect.rs` — таблица `inet ours-tun` (`Plan` → `nft::Batch`), локальные маршруты к
  `127.0.0.1`/`::1` на каждом интерфейсе для сокетов с `SO_BINDTODEVICE` (правило приоритета 1),
  правила fw4 OpenWrt. Наборы адресов хоста и локальные маршруты сверяются раз в 5 с.

## Отличия от sing-tun

- Нет предварительного сопоставления через nfqueue (`auto_redirect_nfqueue`,
  `auto_redirect_reset_mark` принимаются): отказ правилом происходит после рукопожатия.
- Диапазоны uid в наборах nftables сравниваются в сетевом порядке байт (`byteorder`), у sing-tun
  — в порядке хоста, что для диапазонов на little-endian неверно.
- Маршрут таблицы — `dev tun0` без шлюза.
- Нет пакетного чтения и offload: `run` делает `read`/`write` на пакет, устройство открыто без
  `IFF_VNET_HDR`, `TcpNat` — один `Mutex` на все шарды; см.
  [ограничения производительности](../../usage/protocols/tun.md#ограничения-производительности).

## Тесты

Юнит-тесты: `src/packet.rs`, `src/nat.rs`, `src/settings.rs`, `src/route.rs` (правила
сверены с `ip rule` sing-box 1.14.4), `src/config.rs`. `tests/netns.rs` — таблица nftables и
правила в ядре, сверка с `tests/data/` (см. [запуск в отдельном netns](../crates/auto-nft.md#тесты)).
Сквозной сценарий без root — `tests/e2e/netns/tun.sh` (`PROXY=ours` и `PROXY=sing-box`).
