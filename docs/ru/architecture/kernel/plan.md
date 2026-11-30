[English](../../../architecture/kernel/plan.md) | Русский

# План

`Plan` и `Change` объявлены в `crates/api/src/plan.rs`, вычисление — `PlanBetween::between` в
`crates/kernel/src/plan.rs`.

План — что reload делает с каждым компонентом при переходе от графа `old` к графу `new`:

```rust
pub enum Change {
    Added,
    Removed,
    Updated,                                    // изменился отпечаток
    DependencyChanged(BTreeSet<ComponentId>),   // свои опции те же, изменилось то, от чего зависит
}
pub struct Plan {
    pub changes: BTreeMap<ComponentId, Change>,
    pub unchanged: BTreeSet<ComponentId>,
}
```

## Алгоритм

1. Компонент есть только в `new` — `Added`; есть в обоих с разным `fingerprint` — `Updated`.
2. Есть только в `old` — `Removed`.
3. Для остальных компонентов `new` причины `DependencyChanged`:
   - симметрическая разность прямых зависимостей в `old` и `new` (ссылка стала указывать на
     другой компонент или «по умолчанию» сменился);
   - транзитивные зависимости в `new`, помеченные `Added` или `Updated`.

   Нет причин — компонент в `unchanged`.

`Removed` зависимости в причины не попадает отдельно: компонент, ссылавшийся на удалённый,
ловится разностью рёбер.

## Кто читает план

- `Instance::build` (`crates/kernel/src/instance.rs`) берёт из работающей конфигурации готовые
  объекты для id из `plan.unchanged`: outbound'ы, rule-set'ы, правила (`route`), inbound'ы.
  Всё остальное строится заново.
- Фабрика DNS получает план и предыдущий `Dns` и сама решает, что переиспользовать
  (`DnsFactory`, `crates/api/src/module.rs`).
- Юниты получают план в `Build::plan` (например, `ntp` переиспользует работающий клиент,
  `Ntp::reusable`).
- `check --diff` печатает план (`app/ours/src/diff.rs`) — см. [Reload](reload.md).
- `Reloaded::plan` возвращается из `Instance::reload`; бинарник логирует число изменённых
  компонентов.

Первая конфигурация строится с пустым планом (`Plan::default()`), `Build::reload == false`.
