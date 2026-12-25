[English](../../../architecture/modules/cache.md) | Русский

# `cache`

Файл кеша (секция `cache`, в sing-box — `experimental.cache_file`) в собственном
формате: `path` — каталог журналов, а не база bbolt. Владелец состояния держит его в памяти и
дописывает на диск в фоне, так что ответ никогда не ждёт диска.

| | |
|---|---|
| Крейт | `ours-mod-cache`, `modules/system/cache` |
| Feature бинарника | модуль всегда в списке; `cache` → `ours-mod-cache/persistence` |
| Features крейта | `persistence` (`ours-journal`, `rustix`, `tracing`) |

## `requires`

Ничего. Его требуют `router` (remote rule-set'ы), `dns` (ответы, RDRC, FakeIP), `group`
(сохранённый выбор), `subscriptions` (каталог, где лежат сохранённые загрузки). От крейта никто из них
не зависит: файл кеша берут через контракт, `ours_api::cache`.

## `provides`

- `Provide::Unit(Cache)` — при сборке открывает `CacheFile` по опциям; если опции не изменились,
  берёт уже открытый (reload не переоткрывает файл); при `Build::checking` (команда `check`)
  файл не открывает. Публикует файл как `Arc<dyn ours_api::cache::Cache>`
  (`ours_api::cache::publish`; потребители берут его через `ours_api::cache::of`, то есть кеш необязателен). `commit` запоминает
  действующий файл, `close` сбрасывает журналы.
- `Provide::Section { key: "cache" }` — секция целиком (`ours_config::options::CacheFileOptions`, вид `Cache`),
  включается присутствием. Прежнее имя `experimental.cache_file` переписывает в `cache` загрузчик
  (`crates/native-config/src/version.rs`), модуль его не видит.
- `Provide::Schema { name: "cache" }`.

`ours_config::options::file_options(sections)` — опции файла до старта экземпляра (подписки
читают сохранённое раньше). `read_cache_only(sections)` — для команды рядом с работающим
экземпляром: `CacheFile` читает каталог без блокировки, ничего не создаёт и не пишет.

Синтаксис: [`cache`](../../usage/config/cache.md).

## Зависимости

`ours-journal` (журнал записей с контрольными суммами), `ours-api`, `ours-config`, `ours-codec`, `ours-json`.

## Устройство

- `src/module.rs` — `MODULE`, юнит `Cache`, разбор секции.
- `src/enabled.rs` — `CacheFile`, `Cache` контракта (с `persistence`). Содержимое каталога: `lock` (занят, пока
  каталог использует процесс), `fakeip/<server>` (общий для всех `cache_id`, как в sing-box),
  `<scope>/dns`, `<scope>/rdrc`, `<scope>/rule-set/<tag>`, где `<scope>` — `default` или
  `cache_id`; `<scope>/subscription/<name>` там же ведёт сам `subscriptions`.
- `src/preferences.rs` — состояние процесса (выбор в группах, режим) в журнале, по `cache_id`.
- `src/disabled.rs` — сборка без `persistence`: необитаемые handle'ы сохраняют интерфейс.
- `src/options.rs` — схема секции.

## Тесты

`modules/system/cache/tests/preferences.rs` (области `cache_id`, передача при reload,
восстановление после обрыва хвоста журнала); юнит-тесты в `enabled.rs` (в том числе файлы, записанные до контракта), `disabled.rs`.
