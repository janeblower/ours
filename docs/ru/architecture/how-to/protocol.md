[English](../../../architecture/how-to/protocol.md) | Русский

# Добавить протокол (inbound и/или outbound)

Образцы: `modules/protocols/block` (outbound в 50 строк), `modules/protocols/socks` (inbound и
outbound; outbound принимает блок `dial`), `modules/protocols/trojan` (плюс блоки `tls` и `transport`).
Сначала — шаги крейта и сборки из [module.md](module.md).

## 1. Опции

`src/options.rs` — структуры с `#[derive(ours_codec::Options)]` (см.
[codec-derive](../libs/codec-derive.md)). Общие части — из `ours_config::options`, встраиваются
`#[config(flatten)]`:

```rust
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct TrojanInboundOptions {
    #[config(flatten)]
    pub listen: ListenOptions,
    pub users: Vec<TrojanUser>,
    // ...
}

#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct TrojanOutboundOptions {
    #[config(flatten)]
    pub dialer: DialerOptions,
    #[config(flatten)]
    pub server: ServerOptions,
    // ...
}
```

Имена полей — как в sing-box: протокольные члены одинаковы в обоих форматах.

## 2. Декодер блока

Протокольный блок сущности декодируется готовыми функциями `ours_config`
(`crates/config/src/blocks.rs`):

- `listener::<T>` — для inbound: адрес `listen: host:port` разбирается в `listen` +
  `listen_port`, общие члены прослушивания получают родные имена, а поля sing-box, которые
  заменили действия правил, — ошибка;
- `listener_with_users::<T>` — то же для inbound'а с `users`, которые он умеет менять на лету
  (`hot_changed`): `users` не входят в холодную форму, их смена не пересобирает inbound;
- `dialer::<T>` — для outbound: `server: host:port` → `server` + `server_port`,
  `udp_over_tcp` включается присутствием, члены диалера запрещены в протокольном блоке (их
  место — блок `dial`).

## 3. Сборка компонента

- Outbound реализует `ours_api::Outbound` (`crates/api/src/adapter.rs`): `kind`, `tag`,
  `connect_stream`, `connect_packet`; остальное имеет умолчания (`supports` — какие сети
  несёт). Диалер к серверу берётся из контекста: `cx.dialer(tag, blocks)` (трейт
  `ours_config::dial::DialerContext`; он зовёт фабрику, которую публикует модуль `dial`) — тогда
  `detour`, `netns`, `interface`, `fwmark` значат то же, что у `direct`. Отсюда `requires: &["dial"]`;
  от `ours-mod-dial` крейт не зависит (`MODULE_EDGES` в `tests/layers.py`).
- Inbound реализует `ours_api::Inbound`: `start(dispatcher, shard, sockets)` — открыть сокеты
  шарда и передавать соединения в `dispatcher.route_stream`/`route_packet`; `close`. Reload
  стартует замену раньше закрытия старого: передача слушающих сокетов — через `Handover`
  (`ours_net_sys::inherited_tcp_listener` и др.), и только преемнику с той же `socket_identity`
  (`ListenOptions::socket_identity`). `validate_hot`/`hot_changed` — изменения без
  пересборки (пользователи); `attach` — если inbound сам дозванивается; `inject` — если он
  может быть `detour` другого inbound.
- Фабрики имеют тип `fn(tag, &Blocks, &Context) -> Result<Arc<dyn …>, String>`; опции —
  `blocks.protocol::<T>()?`.

## 4. `INBOUND` и `OUTBOUND`

Крейт протокола описывает каждую сторону отдельным модулем, чтобы сборка могла взять только одну.
На сторону, которой нет в `LIST`, ничто не ссылается, и LTO выбрасывает её код. Протокол с одной
стороной (`block`, `tun`, `tproxy`) обходится одной константой `MODULE`.

```rust
#[cfg(feature = "mux")]
const REQUIRES: &[&str] = &["dial", "tls", "transport", "mux"];
#[cfg(not(feature = "mux"))]
const REQUIRES: &[&str] = &["dial", "tls", "transport"];
// BLOCKS и OUTBOUND_BLOCKS добавляют "mux" так же.

pub const INBOUND: ours_api::Module = ours_api::Module {
    name: "trojan-inbound",
    requires: REQUIRES,
    provides: &[
        ours_api::Provide::Blocks { section: "inbounds", key: "trojan", blocks: BLOCKS },
        ours_api::Provide::Schema { name: "inbounds.trojan", schema: |_| ours_config::schema::inbound::<options::TrojanInboundOptions>() },
        ours_api::Provide::Inbound { key: "trojan", decode: decode_inbound,
            build: |tag, blocks, cx| build_inbound(tag, blocks.protocol()?, blocks, cx.services) },
    ],
};

pub const OUTBOUND: ours_api::Module = ours_api::Module {
    name: "trojan-outbound",
    requires: REQUIRES,
    provides: &[
        ours_api::Provide::Blocks { section: "outbounds", key: "trojan", blocks: OUTBOUND_BLOCKS },
        ours_api::Provide::Schema { name: "outbounds.trojan", schema: |_| ours_config::schema::outbound::<options::TrojanOutboundOptions>() },
        ours_api::Provide::Outbound { key: "trojan", decode: ours_config::dialer::<options::TrojanOutboundOptions>,
            build: |tag, blocks, cx| build_outbound(tag, blocks.protocol()?, blocks, cx) },
    ],
};
```

- `name` — `<протокол>-inbound`/`<протокол>-outbound`, имена features бинарника.
- `requires` и блоки зависят от собственной feature крейта `mux`: бинарник включает её любой из
  `mux-*` (`ours-mod-trojan?/mux-smux`), и только тогда сторонам нужен модуль `mux`.
- `key` — ключ протокольного блока в YAML (`outbounds: { name: { trojan: {...} } }`) и тип в
  sing-box.
- `Provide::Blocks` — какие ещё блоки сущность принимает (`tls`, `transport`, `dial`, `mux`).
  Тип, который их не объявил, не принимает ни одного блока, декодируемого модулями. Блоки
  `tls`/`transport`/`mux` берутся из `Blocks` при сборке: `ours_transport_api::client(blocks,
  &setup, Caps::STREAM)` (см. [transport.md](transport.md)), TLS — через фабрику
  `ours_tls_options::Tls::of(cx.services)` (`client`, `server`) и `ours_api::tls`.
- `Provide::Schema` с именем `inbounds.<key>`/`outbounds.<key>` — часть JSON Schema;
  `ours_config::schema::inbound/outbound::<T>()` строят её из таблицы полей.

## 5. Вне модуля

- Бинарник ([module.md](module.md)): features `<протокол>-inbound` и `<протокол>-outbound`
  (каждая с `"tls"`, если нужен TLS), общая `<протокол> = ["<протокол>-inbound",
  "<протокол>-outbound"]` и две строки в `LIST`:

  ```rust
  #[cfg(feature = "trojan-inbound")]
  ours_mod_trojan::INBOUND,
  #[cfg(feature = "trojan-outbound")]
  ours_mod_trojan::OUTBOUND,
  ```
- Подписки: чтобы сервер этого протокола импортировался, протокол должен быть в `PROTOCOLS`
  (`modules/config/subscriptions/src/lib.rs`), а форматы — уметь его читать
  ([subscription-format.md](subscription-format.md)).

## 6. Тесты

- `modules/protocols/<имя>/tests/` — сквозной тест на loopback: свой `LIST` модулей
  (`dispatch`, `dial`, `tls`, `cache`, `direct`, новый), `ours_testkit::config(...)`,
  `ours_kernel::Instance`; порт — `ours_testkit::free_port()`. Образец —
  `modules/protocols/socks/tests/socks.rs`.
- Совместимость с sing-box в обе стороны — `tests/interop/protocols_singbox.py` (описание
  пары в `tests/interop/pair.py`) и матрица совместимости внешнего стенда `benchlab`
  ([Бенчмарки](../testing/benchmarks.md)).
- E2E-сценарий `tests/e2e/scenarios/<имя>/` — `check.sh`, `ours.yaml`, `sing-box.json`,
  должен проходить с `PROXY=sing-box` и `PROXY=ours` — см. [E2E](../testing/e2e.md).
