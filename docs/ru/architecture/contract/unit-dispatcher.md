[English](../../../architecture/contract/unit-dispatcher.md) | Русский

# Юниты и диспетчер

`Provide::Unit`, `Provide::Dispatcher` — `crates/api/src/module.rs`; трейты диспетчера —
`crates/api/src/dispatch.rs`.

## `Unit`

```rust
Provide::Unit(fn() -> Box<dyn Unit>)

trait Unit: Send + Sync {
    fn build(&self, build: &mut Build<'_>) -> Result<Box<dyn Stage>, String>;
    fn close(&self) {}
}
trait Stage: Send { fn commit(self: Box<Self>) {} }
```

Часть модуля, живущая весь срок экземпляра, через reload'ы: хранилище сертификатов, кеш-файл,
NTP, менеджер подписок. Слота нет: модуль может дать несколько юнитов. Жизненный цикл, порядок
и таблица юнитов модулей — [Юниты и сервисы](../kernel/units.md).

Правило для `build`: ничего не открывать такого, что надо откатывать, если reload не удастся;
всё побочное — в `Stage::commit`.

## `Dispatcher`

```rust
Provide::Dispatcher(fn(routing: Routing, services: &mut Services) -> Arc<dyn DispatchControl>)
```

Ровно один модуль сборки (проверяет `Modules::new`). Фабрика вызывается один раз на
`Instance` с первой маршрутизацией; что она кладёт в `services`, экземпляр отдаёт по типу весь
срок жизни (`dispatch` кладёт `Arc<Tracker>` и `Arc<Dispatcher>`).

### `Dispatch` — что видят inbound'ы

| Метод | Что |
| --- | --- |
| `route_stream(stream, metadata)` | маршрутизировать поток и перекачивать до конца |
| `route_packet(conn, metadata, idle)` | маршрутизировать пакетный поток; `idle` — таймаут простоя (правило может сократить) |
| `connect(metadata)` | маршрутизировать и соединиться, вернуть `Connected { stream, metadata, tracked: Guard }` без relay |
| `inject(tag, stream, source)` | передать поток inbound'у `tag` (его `detour`) |
| `inject_packet(tag, conn, source)` | передать поток датаграмм inbound'у `tag` (его `detour`) |

`Guard` держит соединение в учёте, пока жив поток, отданный вызывающему; `Release` — кому
сообщить о конце.

### `DispatchControl` — чем управляет ядро

| Метод | Что |
| --- | --- |
| `switch(routing)` | новые соединения — по `routing` |
| `settle(cut)` | живые соединения — по политикам, пользователей из `cut` закрыть; вернуть `(closed, kept)` |
| `close_inbound(tag)`, `close_revoked()` | закрыть соединения inbound'а или те, доступ которых отозван; вернуть сколько |
| `preview(&routing, cut, closing)` | `ConnectionImpact { closed, kept, moved, by, examples }` без изменений |
| `rule_set_updated(tag)` | пересмотреть соединения, чьи правила смотрели на rule-set |
| `rule_sets_changed()` | `Notify`, который будится после обновления rule-set'а |

### `Routing`

Снимок, по которому маршрутизируют: `rules`, `outbounds` по тегу, `default` (`route.final`
или первый), `policies` (`Policies`: `reload.connections` и блоки `reload` inbound'ов и
outbound'ов), `dns`, `host`, `inbounds` по тегу (для `inject` и `inject_packet`), `veto` (сервис `Vetoes`: последнее слово
модуля после правил), `half_close_timeout` (`route.tcp_half_close_timeout`). Строит ядро
([Экземпляр](../kernel/instance.md)); как применяются политики — [Reload](../kernel/reload.md).

`UDP_TIMEOUT` (300 с) — таймаут пакетного потока, если inbound не задал свой.

Реализация — модуль `dispatch` ([описание](../modules/dispatch.md), путь соединения —
[Путь данных](../data-path.md)).
