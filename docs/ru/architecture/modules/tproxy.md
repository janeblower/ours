[English](../../../architecture/modules/tproxy.md) | Русский

# `tproxy`

Inbound `tproxy`: соединения и пакеты, которые nftables `tproxy` перенаправляет на него.
Исходное назначение берётся из сокета; UDP-ответы уходят с адреса, на который клиент слал.

| | |
|---|---|
| Крейт | `ours-mod-tproxy`, `modules/protocols/tproxy` |
| Feature бинарника | `tproxy`; `auto-nft` (= `ours-auto-nft` + `tproxy` + `router`) |
| Features крейта | нет |

## `requires`

Ничего: inbound только принимает, outbound'а и TLS у него нет.

## `provides`

- `Provide::Inbound { key: "tproxy", decode: config::decode }` — свой декодер: `udp_nat` и
  `auto_nft` — вложенные блоки, `auto_nft` получает все значения по умолчанию явно.
- `Provide::Check(config::check)` — проверка всей конфигурации при загрузке: `auto_nft` — не
  более чем у одного inbound'а; с `auto_nft.dns` адреса `dns.listen` (inbound'ы `direct`,
  поставленные модулем `dns`) должны быть достижимы перенаправлением; маска метки.
- `Provide::Schema { name: "inbounds.tproxy" }` — схема с блоками `udp_nat` и `auto_nft`.

Синтаксис: [`tproxy`](../../usage/protocols/tproxy.md).

## Зависимости

`ours-net-sys` (прозрачные сокеты, netns), `ours-relay` (`UdpNat`, `tproxy`), `ours-api`, `ours-codec`,
`ours-json`.

## Устройство

- `src/lib.rs` — `TProxyInbound`: TCP и/или UDP (`network`); `UdpNat` общий для шардов (пакеты
  клиента могут прийти в сокет любого). Сокеты обслуживают `ours_relay::tproxy::{accept, receive}`, общие с
  [`wireguard`](wireguard.md): `Replies` — сокеты ответа одного flow, по одному на
  удалённый адрес, от которого он слышал. Принятое TCP-соединение обслуживает наименее
  загруженный шард (`ours_runtime::balance::spawn_accepted`, как у остальных TCP-inbound'ов):
  несколько соединений, открытых разом, хеш reuseport часто кладёт на один шард.
- `src/config.rs` — запись в нативной конфигурации (`udp_nat.mapping`/`filtering`/`max_flows` →
  `udp_mapping`/`udp_filtering`/`udp_nat_max`; `auto_nft`, включая `mark` вида `value/mask`),
  `check`, `schema`.
- `src/options.rs` — `TProxyInboundOptions`.

## `auto_nft`

Сами таблицы nftables, policy routing и «настоящие» DNS-ответы — не в модуле, а в крейте
`ours-auto-nft` и в бинарнике (`app/ours/src/auto_nft.rs`); что захватывать, решает анализ
правил `router` (`modules/routing/router/src/bypass.rs`). Поэтому `auto-nft` тянет `router`.

## Ограничения

`detour` и прослушивание в `netns` отклоняются при сборке.

## Тесты

Юнит-тесты в `src/config.rs`; поведение на стенде — `tests/e2e/`.
