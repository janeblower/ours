[English](../../../architecture/modules/redirect.md) | Русский

# `redirect`

Inbound `redirect`: TCP-соединения, которые netfilter `redirect`/`dnat` привёл на него;
назначение — `SO_ORIGINAL_DST` (`IP6T_SO_ORIGINAL_DST` для IPv6).

| | |
|---|---|
| Крейт | `ours-mod-redirect`, `modules/protocols/redirect` |
| Feature бинарника | `redirect` |
| Features крейта | нет |

## `requires`

Ничего.

## `provides`

- `Provide::Inbound { key: "redirect" }` — опции `ListenOptions`, как у sing-box.
- `Provide::Schema { name: "inbounds.redirect" }`.

Синтаксис: [`redirect`](../../usage/protocols/redirect.md).

## Устройство

`src/lib.rs`: слушатель на каждом шарде (`SO_REUSEPORT` при нескольких), передача сокета при
reload, как у `tproxy`; принятое соединение — наименее загруженному шарду.

## Ограничения

`detour` и прослушивание в `netns` отклоняются при сборке.

## Тесты

`tests/e2e/netns/tun.sh` (часть `redirect`).
