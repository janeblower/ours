[English](../../../architecture/how-to/module.md) | Русский

# Добавить модуль в бинарник

Модуль — крейт `ours-mod-<имя>` в `modules/<группа>/<имя>`, описывающий себя константой
`MODULE: ours_api::Module`. Ядро узнаёт о модулях только из списка `LIST` бинарника.

## 1. Крейт

1. Каталог `modules/<группа>/<имя>/` (группы: `protocols`, `transports`, `routing`, `dns`,
   `system`, `config`). Члены workspace — `modules/*/*`, отдельно добавлять не нужно.
2. `Cargo.toml`: `name = "ours-mod-<имя>"`, `version.workspace = true` и т.д., в конце
   `[lints] workspace = true` (там `unsafe_code = "forbid"`). `tests/layers.py` требует: крейт
   под `modules/` — ровно те, чьё имя начинается с `ours-mod-`.
3. Зависимости: `ours-api`, `ours-codec`, `ours-json` и нужные `libs/`/`crates/`; **не** `ours-kernel`
   (только `[dev-dependencies]` для тестов).
4. Строка в корневом `Cargo.toml`, `[workspace.dependencies]`:
   `ours-mod-<имя> = { path = "modules/<группа>/<имя>" }` (с `default-features = false`, если у
   крейта есть features, которыми управляет бинарник).

## 2. `MODULE`

```rust
pub const MODULE: ours_api::Module = ours_api::Module {
    name: "<имя>",            // = имя feature бинарника
    requires: &["dial"],      // модули, чьи точки, сервисы или крейты используются
    provides: &[ /* Provide::... */ ],
};
```

- `name` уникален в бинарнике и совпадает с feature, которая включает модуль: по нему ошибка
  конфигурации называет, какую feature включить (`not built in (feature `…`)`).
- `app/ours/build.rs` находит модули **текстом**: строка `const …: ours_api::Module =`
  (или `: Module =`) в `src/` крейта под `modules/`, и литералы `name:`, `key:`, `point:`,
  `block:` внутри. Значит: `name` и ключи `Provide` — строковые литералы прямо в описании. Сейчас
  каждый крейт описывает один модуль — `MODULE`.
- Варианты `Provide` и что они значат — [Контракт](../contract/README.md).

## 3. Feature и `LIST` бинарника

1. `app/ours/Cargo.toml`:
   - `[dependencies]`: `ours-mod-<имя> = { workspace = true, optional = true }`;
   - `[features]`: `<имя> = ["dep:ours-mod-<имя>", …]` — плюс features модулей, которые он
     требует, если они сами отключаемы (`trojan = ["dep:ours-mod-trojan", "tls"]`,
     `dns = ["dep:ours-mod-dns", "router"]`);
   - добавить `<имя>` в `default`, если модуль должен быть в обычной сборке.
2. `app/ours/src/modules.rs`, массив `LIST`:

   ```rust
   #[cfg(feature = "<имя>")]
   ours_mod_<имя>::MODULE,
   ```

   Порядок в `LIST` не важен: `Modules::new` (`crates/kernel/src/modules.rs`) упорядочивает
   модули после тех, что они требуют.

## 4. Что проверяется само

- **Компиляция** — `const _: () = assert!(requires_are_listed(LIST), …)` в `modules.rs`:
  feature, включающая модуль без требуемого, не собирается. Так `tests/features.py` ловит
  неверные `[features]`.
- **`Modules::new`** (тест `the_list_is_sound` и старт бинарника): имена и ключи уникальны,
  требуемые модули есть, точка, которую расширяют (`Provide::Extension`/`Provide::Block`),
  открыта модулем, который в `requires`; нет циклов; ровно один `Dispatcher`.
- **`every_module_of_the_workspace_is_listed_or_left_out_by_its_feature`**: модуль либо в
  `LIST` с тем же набором слотов, что нашёл `build.rs`, либо выключен feature с его именем.
  Модуль без feature и не в `LIST` — ошибка теста.
- **`a_module_requires_the_modules_its_crate_depends_on`**: если `[dependencies]` крейта
  модуля содержат крейт другого модуля, тот должен быть в `requires` (необязательная
  зависимость — только когда её модуль в сборке).
- **`omitted_inbound_…`/`omitted_outbound_…`**: тип, выключенный feature, отклоняется
  загрузчиком с `not built in` и списком доступных.

## 5. Прогон

```sh
python3 tests/run.py -- cargo test -p ours-mod-<имя>
python3 tests/run.py -- cargo test -p ours --bin ours modules
python3 tests/layers.py
python3 tests/run.py -- python3 tests/features.py
```

Перед слиянием — полный набор из [Проверок](../testing.md) (workspace, Clippy, MIPS).
