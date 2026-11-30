[English](../../../architecture/how-to/rule-condition.md) | Русский

# Добавить условие правила

Условие — ключ в `match` правила маршрута, DNS-правила или правила rule-set. Модуль добавляет
его через `Provide::Condition`; роутер находит условие по ключу и не знает модуля по имени.
Образец — `modules/routing/rule-process` (`process_name`, `process_path`, `user`…).

Встроенные условия (`domain*`, `ip_cidr`, порты, сеть…) живут в самом `ours-mod-router` под его
features (`rule-ip`, `rule-domain`, …); отдельный модуль нужен, когда условию нужны свои
зависимости (здесь — `ours-net-info` и `regex`) или его надо выключать отдельно.

## Как устроена точка

- `ours-mod-router` открывает точку `conditions` (`Provide::Point("conditions")` в
  `modules/routing/router/src/lib.rs`).
- `Provide::Condition(Entry)` занимает слот `("conditions", key)` (`crates/api/src/module.rs`).
- `Entry` (`crates/api/src/rules.rs`):
  - `key` — имя в `match`;
  - `group` — как условие объединяется с соседними: `Group::Each` — самостоятельное, должно
    совпасть; другие группы (`SourceAddress`, `DestinationPort`…) — ИЛИ внутри группы, как
    в sing-box;
  - `applies` — где допустимо: `Place::Route`, `Place::Dns`;
  - `decode(node, scope) -> Result<Arc<dyn Condition>>` — разобрать значение;
  - `schema() -> Value` — JSON Schema значения.
- `Condition`: `matches(&Subject) -> bool`; `describe()` — как в логах и explain
  (`process_name=[curl wget]`); `decide(&Probe)` — значение условия по тому, что известно о
  потоке до того, как его увидит процесс (адрес, порт, домен — так `auto_nft` решает, что
  перехватывать); `Truth::Unknown` по умолчанию оставляет поток процессу; `needs()` — что
  роутер должен узнать до обхода
  правил (`Needs { process, neighbour, network_type }`).

## Шаги

1. Крейт `modules/routing/rule-<имя>`, пакет `ours-mod-rule-<имя>` — по [module.md](module.md).
   Зависимости: `ours-api`, `ours-codec`, `ours-json` и то, что нужно условию. От `ours-mod-router`
   зависеть не нужно: всё через контракт.
2. Тип условия и `impl ours_api::rules::Condition`. Данные соединения — из `subject.metadata`;
   если условию нужно то, что ищется отдельно (процесс, сосед), — объявить это в `needs()`,
   иначе поле останется пустым:

   ```rust
   fn needs(&self) -> Needs {
       Needs { process: true, ..Needs::default() }
   }
   ```

3. Декодер: значение — строка или список (`Listable<T>` из `ours_codec::types`); ошибка — с
   позицией (`ours_config::error(node.span, …)`). `describe` строится один раз при
   декодировании и повторяет sing-box (включая его сокращения).
4. `MODULE`:

   ```rust
   const EVERYWHERE: &[Place] = &[Place::Route, Place::Dns];

   pub const MODULE: ours_api::Module = ours_api::Module {
       name: "rule-process",
       requires: &["router"],
       provides: &[
           Provide::Condition(Entry { key: "process_name", group: Group::Each,
               applies: EVERYWHERE, decode: process_name, schema: strings }),
           // ...
       ],
   };
   ```

   `requires: &["router"]` — точку `conditions` открывает роутер.
5. Бинарник: feature `rule-<имя> = ["router", "dep:ours-mod-rule-<имя>"]`, при необходимости
   включить её в зонтичную `rule-conditions` (как `rule-process`), строка в `LIST` — см.
   [module.md](module.md).

## Тесты

`modules/routing/rule-process/tests/rules.rs`: условия проверяются через настоящий роутер
без ядра — `ours_route_api::rules::Detached(&[&MODULE])` даёт область, в которой правило находит
условия модуля, правила компилирует `ours_mod_router::compile_with`, обходит `ours_route_api::walk::walk`.
`ours-mod-router` с нужными features — в `[dev-dependencies]`.
