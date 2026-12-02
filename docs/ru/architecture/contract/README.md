[English](../../../architecture/contract/README.md) | Русский

# Контракт модулей (`ours-api`)

`crates/api` — всё, о чём договариваются [ядро](../kernel/README.md) и модули. Модуль — это
константа `MODULE: ours_api::Module` в крейте `ours-mod-*`: имя, список модулей, на которые он
опирается, и перечень того, что он предоставляет (`Provide`). Ядро и загрузчик конфигурации
находят всё через эти перечни; прямых вызовов «ядро → конкретный модуль» нет.

```rust
pub const MODULE: ours_api::Module = ours_api::Module {
    name: "transport-ws",
    requires: &["transport"],
    provides: &[ours_api::Provide::Block { block: "transport", key: "ws", decode: ... }],
};
```

## Описание модуля

- [Module и слоты](module.md) — `Module`, `Provide::slot`, `Known`.
- [requires](requires.md) — что значит «требует» и как это проверяется.

## Виды `Provide`

| Вид | Документ |
| --- | --- |
| `Inbound`, `Outbound`, `Endpoint`, `Blocks` | [Inbound и outbound](inbound-outbound.md) |
| `Point`, `Extension`, `Block` | [Точки и расширения](points.md) |
| `Section`, `Source`, `Check`, `RuleSet` | [Секции, источники, проверки](sections.md) |
| `Rules`, `RuleSets`, `Condition`, `Dns` | [Правила, rule-set'ы, условия, DNS](routing.md) |
| `Unit`, `Dispatcher` | [Юниты и диспетчер](unit-dispatcher.md) |
| `Schema` | [JSON Schema](schema.md) |

## Общие типы

- [Сервисы](services.md) — `Services`: что модули публикуют друг для друга по типу.
- [Типы времени выполнения](runtime-types.md) — `Metadata`, `Stream`, `PacketConn`, `Context`,
  `DnsCell`, `DialTable`, `Host`, `ShardInfo`.
- [Опции](options.md) — `ours_config::options`: типы опций, которые читают ядро
  и несколько модулей.

Декодированная конфигурация (`ours_api::config`: `Config`, `Blocks`, `Decoded`, `Decoders`,
`Part`, `Scope`, хелперы декодеров) описана в [Конфигурации](../config/README.md), типы — в
[Типы `ours_api::config`](../config/contract-types.md).

## Модули `ours-api`

| Файл | Что |
| --- | --- |
| `module.rs` | `Module`, `Provide`, фабрики, `Unit`/`Stage`/`Build`, `Extensions`, `Known` |
| `adapter.rs` | `Inbound`, `Outbound`, `Group`, `RuleSet`, `Outbounds`, `Context`, `unavailable` |
| `dispatch.rs` | `Dispatch`, `DispatchControl`, `Routing`, `Policies`, `Connected`, `Guard` |
| `route.rs` | `Action`, `Rules`, `Evaluation`, `Needs`, `Traced` |
| `rules.rs` | `Condition`, `Entry`, `Place`, `Group` — условия, добавляемые модулями |
| `dns.rs` | `Dns`, `DnsCell`, `DnsContext`, `Resolver`, `FakeIp`, `no_dns` |
| `config.rs` | декодированная конфигурация (помощники разбора, хелперы JSON Schema и значения по умолчанию — в `ours-config`) |
| `component.rs`, `plan.rs`, `shard.rs` | `ComponentId`, `Plan`, `ShardInfo`/`Handover` |
| `services.rs`, `dial_table.rs`, `host.rs`, `network.rs` | реестр сервисов, таблица detour, хост, сетевая стратегия |
| `session.rs`, `stream.rs` | метаданные, потоки |
| `dial.rs`, `tls.rs`, `udp.rs` | диалер, TLS-клиенты и серверы и UDP-сторона диалера: их реализуют модули `dial` и `tls` для других модулей, `ours-http`, `ours-proto` и `ours-quic` |
| `cache.rs` | `Cache`, `Store`, `SavedRuleSet`, `Journal` и `Snapshot` (хранилище, которое пишется вслед за владельцем): файл кеша, который модуль `cache` публикует для `dns`, `group`, `router` |
| `memory.rs` | `set_purge`, `purge`: бинарь ставит очистку своего аллокатора (`ours-alloc`), `router` зовёт её после сборки rule-set |
| `mux.rs` | `MuxClient`, `MuxServer`, `Session`, `Route` и ручки блока `mux` `Client`, `Server`: мультиплексоры, которые модуль `mux` реализует для `trojan`, `vless`, `shadowsocks` |
| `options.rs` | `DomainStrategy`, `DNSQueryType`, `ReloadPolicy`, `UDPNATBehavior`, `UDP_NAT_MAX`: значения опций, которые называют трейты контракта |
| `admin.rs` | `Admin`, `Endpoints`: эндпоинты Admin API, которые обслуживает модуль |
| `detour.rs` | `detour`: `detour` входа на другой вход |
| `panic.rs` | что завершает паника: в задаче соединения — только это соединение |
| `task.rs` | `spawn`, `boxed`: запуск задач за одним типом future |
