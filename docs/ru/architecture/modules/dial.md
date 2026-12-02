[English](../../../architecture/modules/dial.md) | Русский

# `dial`

Как outbound'ы и DNS-транспорты открывают соединения: единый `Dialer`, в котором в одном месте
учтены `detour`, `netns`, адреса привязки, метка, интерфейс и сетевая стратегия. Другие модули этот
крейт не называют: они понижают `DialOptions` и получают диалер через `ours_config::dial` и
`ours_api::dial::Dialer` контракта.

| | |
|---|---|
| Крейт | `ours-mod-dial`, `modules/system/dial` |
| Feature бинарника | нет, всегда в сборке |
| Features крейта | нет |

## `requires`

Ничего — базовый слой. Его требуют почти все исходящие модули (`direct`, `socks`, `shadowsocks`,
протоколы поверх TLS/QUIC, `dns`, `ntp`, `subscriptions`): они зовут опубликованную им фабрику, а не
его крейт.

## `provides`

- `Provide::Unit(Namespaces)` — при сборке (и в `ours check`) читает секцию `network_namespaces`,
  разрешает теги в пути и кладёт `Arc<ours_net_sys::netns::Namespaces>` в сервисы
  (`ours_config::dial::namespaces(services)` достаёт их), а также публикует диалеры: `Factory`,
  реализацию `ours_config::dial::Dialers`, через `ours_config::dial::publish`.
- `Provide::Point("dial")` и `Provide::Block { block: "dial", key: "outbound" }` — блок `dial`
  outbound'а (`block::decode`).
- `Provide::Section { key: "network_namespaces" }` — список пространств, сущности по `tag`.

Пользовательский синтаксис: [блок `dial`](../../usage/blocks/dial.md),
[`network_namespaces`](../../usage/config/network-namespaces.md).

## Зависимости

`ours-api`, `ours-config`, `ours-net-sys` (сокеты, netns), `ours-bufpool`, `ours-codec`, `ours-json`.

## Устройство

- `src/lib.rs` — `Dialer` (`stream`, `packet`, `addresses`, `udp_socket`; реализует
  `ours_api::dial::Dialer` и `ours_api::udp::UdpDialer`), `Factory` (`ours_config::dial::Dialers`:
  `dialer`, `with_detour`), `network_namespaces`, константы `FALLBACK_DELAY` (300 мс, гонка
  семейств) и `TCP_CONNECT_TIMEOUT` (5 с).
- `crates/config/src/dial.rs` (`ours_config::dial`, вне модуля) — `DialOptions` (`from_abstract`,
  `from_options*`: как `NewDefault` sing-box; netns проверяется при сборке, а не при первом dial),
  `namespaces(services)`, `options(blocks)` и `RESOLVER`, трейт `Dialers` с `publish`/`dialers` и
  `DialerContext` (`dialer`, `dialer_of`) для построения диалеров компонента из `Context`.
- `src/block.rs` — блок `dial`: разбор общий с DNS-upstream'ами — `ours_config::dial_members`:
  `interface` и `fwmark` — это `bind_interface` и `routing_mark` sing-box (sing-box-имя —
  ошибка «`bind_interface` is `interface` here»), блоки `interfaces` (`INTERFACES`), `bind`
  (`DIAL_BIND`), общие `tcp` (`config::tcp`, с `keep_alive: false | {idle, interval}`) и `udp`
  (`DIAL_UDP`) — те же `tcp` и `udp`, что в `listener` входа; `domain_resolver`,
  `domain_strategy` и `protect_path` отклоняются, значение
  не-блок — ошибка. Блок, который загрузчик добавляет outbound'у по `dns.rules`, —
  `ours_config::dial::RESOLVER` (`domain_resolver`); `ours_config::dial::options(blocks)` даёт
  итоговые `DialerOptions` компонента.
- `src/namespace.rs` — `NetworkNamespace` и его варианты (`default`, `unshare`; `unshare` не
  создаётся рантаймом и отклоняется).

## Особенности

- `detour` разрешается через `ours_api::DialTable` (outbound'ы экземпляра по тегу). Диалер получает слабую ссылку на таблицу при сборке;
  успешный reload меняет её снимок. DNS-транспорт может использовать фиксированный detour
  через `with_detour`.
- `ours_api::host::HostCell` хранит настройки маршрута для `auto_detect_interface` и стратегии сети. Ядро
  обновляет ячейку сохранённого outbound после успешного reload.
- Адреса: найденные действием `resolve` или разрешённые сейчас через DNS экземпляра; гонка по
  семействам — только для разрешённых сейчас.

## Тесты

`modules/system/dial/tests/`: `dial.rs` (цепочки detour, неизвестный тег, bind, override),
`udp_options.rs` (фильтрация пиров, connected/domain reply), `dial_regressions.rs`; юнит-тесты в
`src/lib.rs`, `src/block.rs`.
