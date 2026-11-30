[English](../../../architecture/crates/native-config.md) | Русский

# ours-native-config

`crates/native-config` — загрузчик нативной YAML-конфигурации, правка её текста на месте и
JSON Schema формата.

Устройство загрузки по шагам — в [Конфигурации](../config/README.md); здесь — крейт как
целое.

## Что делает

- `load(text, decoders)` / `load_located` / `load_with` → `Loaded`/`Config`: YAML читается
  [`ours-yaml`](../libs/yaml.md), проверяется по нативной схеме (имена, ссылки), каждая секция,
  сущность и блок уходит модулю-владельцу через `Decoders` (их даёт ядро —
  `Modules::decoders()`). Результат — `ours_api::config::Config`, который берёт ядро. Ошибки
  указывают строку и столбец YAML.
- `entity.rs` — верхний уровень (`TOP_LEVEL`), inbounds, outbounds, groups, блоки сущностей
  (`ENTITY_BLOCKS`: `tls`, `transport`, `dial`, `mux`, `reload`), `defaults`, сервера
  подписок; `rules.rs` — `route` и rule-sets; `dns.rs` — секция `dns` вокруг того, что читает
  её модуль; `tree.rs` — обход YAML-дерева со span'ами (`Map`, `Origin`, `Names`).
- `edit.rs` — правка YAML-текста на месте: замена/перемещение объекта или элементов списка,
  остальной документ (с комментариями) не трогается. Используется дашбордом.
- `schema.rs` — `json_schema(decoders)`: схема для редакторов (yaml-language-server). Каркас
  строит загрузчик, члены блоков — из таблиц полей `#[derive(Options)]` и частей, которые
  модули описывают `Provide::Schema`.
- `view::runtime` — загруженная конфигурация для того, что её показывает (дашборд).
- `is_native_path` — нативный ли файл по пути (бинарник так отбирает файлы `-c`/`-C`).

## Кто использует

Бинарник (`app/ours/src/main.rs`: чтение файлов и каталогов конфигурации, загрузка),
`ui` (feature `api`), `ours-testkit`. Модули — только в dev-зависимостях.

## Особенности

- Зависит только от `ours-api`, `ours-codec`, `ours-json`, `ours-yaml` — ни от ядра, ни от модулей:
  что за секции и типы существуют, загрузчик узнаёт из `Decoders`.
- Но список секций верхнего уровня задан руками: `TOP_LEVEL` и порядок разбора в
  `crates/native-config/src/entity.rs`, `SECTIONS` в `crates/native-config/src/schema.rs`.
  Новая секция требует правки здесь — см. [how-to: секция](../how-to/section.md).
- Схема транспортов тоже собрана руками (`TRANSPORTS` в `schema.rs`, типы
  `ours_api::options::V2Ray*Options`), а не из модулей транспортов.

## Тесты

`crates/native-config/tests/`: `load.rs` (загрузка), `schema.rs` (общие defaults, шаблоны,
ссылки, логика, ошибки с позициями), `json_schema.rs` (схема против того, что формат
принимает), `subscriptions.rs` (имена, фильтры, патчи, группы подписок), `auto_nft.rs`.
Общие помощники — `crates/native-config/tests/common/`. В dev-зависимостях — почти все модули.
