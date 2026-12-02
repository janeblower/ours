[English](../../../architecture/contract/module.md) | Русский

# `Module` и слоты

`crates/api/src/module.rs`.

```rust
pub struct Module {
    pub name: &'static str,                 // уникально в бинарнике
    pub requires: &'static [&'static str],  // модули, чьи точки или сервисы используются
    pub provides: &'static [Provide],
}
```

Всё статично (`const`): модуль ничего не регистрирует во время выполнения, его описание —
данные, которые проверяет [`Modules::new`](../kernel/modules.md) и текстом разбирает
`build.rs` бинарника ([Сборка](../build.md)). Отсюда требования к виду описания:

- константа объявлена как `const NAME: ours_api::Module = ours_api::Module { ... }` (или
  `: Module = Module {`);
- `name`, ключи, точки, имена секций и схем — строковые литералы прямо в теле;
- описание вне `#[cfg(test)] mod tests`.

`requires` может быть константой с `cfg` (`vless` требует `mux` только с feature `mux`);
`build.rs` `requires` не читает.

Обычно имя модуля совпадает с именем Cargo feature бинарника, которая его включает: оно
попадает в сообщения «not built in (feature `<имя>`)».

## Слот

`Provide::slot()` — куда вклад попадает и под каким ключом. Два модуля одной сборки не могут
занять один слот.

| `Provide` | Слот `(point, key)` |
| --- | --- |
| `Inbound { key }` | `("inbounds", key)` |
| `Outbound { key }` | `("outbounds", key)` |
| `Endpoint { key }` | `("endpoints", key)` |
| `RuleSets(_)` | `("rule_sets", "")` |
| `Rules(_)` | `("rules", "")` |
| `Dns(_)` | `("dns", "")` |
| `Dispatcher(_)` | `("dispatcher", "")` |
| `Point(name)` | `("points", name)` |
| `Extension { point, key }` | `(point, key)` |
| `Block { block, key }` | `(block, key)` |
| `Section { key }` | `("sections", key)` |
| `RuleSet { key }` | `("rule_sets", key)` |
| `Schema { name }` | `("schemas", name)` |
| `Condition(entry)` | `("conditions", entry.key)` |
| `Unit`, `Blocks`, `Source`, `Check` | нет слота — может быть сколько угодно |

Синглтоны (`RuleSets`, `Rules`, `Dns`, `Dispatcher`) имеют пустой ключ: в сборке не больше
одного. `RuleSets` (фабрика) и `RuleSet { key }` (источник `remote`/`file`/`inline`) делят
точку `rule_sets`, но ключи разные.

`Provide::extension()` — для `Extension`, `Condition` и `Block` (его `BlockDecoder`) возвращает `(point, key, &dyn Any)`;
из них собирается `Extensions` ([Точки и расширения](points.md)).

## `Known`

```rust
pub struct Known { pub module: &'static str, pub provides: &'static [(&'static str, &'static str)] }
```

Модуль workspace и его слоты — независимо от того, собран ли он. Таблицу `KNOWN` генерирует
`build.rs`; ядро получает её через `Modules::with_known` и отличает в ошибках «этот модуль не
собран» от «такого нет вовсе». Тест бинарника сверяет слоты из `KNOWN` со слотами `LIST`.

## Модули workspace

Список с тем, что каждый предоставляет, — [Модули](../modules/README.md).
