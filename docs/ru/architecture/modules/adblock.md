[English](../../../architecture/modules/adblock.md) | Русский

# `adblock`

Фильтрация клиентских DNS-запросов по спискам AdGuard, hosts, доменов и `.srs`: блокировки,
исключения, `$dnsrewrite`, настройки по клиентам, статистика, журнал запросов, Admin API.
Секция `adblock` целиком применяется на месте.

| | |
|---|---|
| Крейт | `ours-mod-adblock`, `modules/dns/adblock` |
| Feature бинарника | `adblock` (включает `dns`) |
| Features крейта | нет |

## `requires`

- `dns` — расширяет его точку `dns_filter` (ключ `skip_adblock`) и встаёт в его хук
  `ours_dns_types::filter::Hook`. Крейт от `ours-mod-dns` не зависит: связь через
  `ours-dns-types`.
- `dial` — списки без `via` качаются через `Dialer` с DNS конфигурации.
- `tls` — HTTPS-загрузка: клиенты из фабрики `ours_tls_options::Tls`, которую публикует модуль.

## `provides`

- `Provide::Section { key: "adblock" }` — `syntax::section` → `Options`, `Decoded::hot()`, без
  частей: секция не попадает в граф reload и ничего не пересобирает.
- `Provide::Schema { name: "adblock" }`.
- `Provide::Extension { point: "dns_filter", key: "skip_adblock" }`.
- `Provide::Unit(runtime::Unit)` — один на экземпляр; при секции публикует `Arc<Shared>`,
  `Hook(Shared)`, `Vetoes(Shared)` и `Admin` с эндпоинтами `adblock`; `commit` вызывает
  `Shared::configure`.

Синтаксис: [`adblock`](../../usage/config/adblock.md).

## Устройство

- `src/rules.rs` — разбор строк: hosts, домены, AdGuard (`@@`, модификаторы, `/regex/`), `.srs`
  (через `ours_srs::read`, домены и правила AdGuard из дампа). Правила `||d^`, `|d^`, `d`,
  hosts с нулевым адресом (с `$important` или без) — ключи имён: перевёрнутое имя и тег
  (биты: поддомены, исключение, important), все в одном буфере. Остальное — `Rule` с шаблоном
  (`*`, якоря `|`/`||`, конец `^`/`|`) или `regex`, клиентами, типами, перезаписью.
- `src/names.rs` — `Names`: ключи в виде 56-битных хешей (перемешивание wyhash, константы
  зафиксированы), по одному множеству Elias–Fano на тег; `walk` хеширует каждый суффикс
  перевёрнутого имени до `.` и проверяет множество каждого тега. Около 5 байт на ключ; имя не из
  списка совпадает с вероятностью n / 2^56 на суффикс (вероятности для пользователя:
  `docs/ru/usage/config/adblock.md`, «Ложные срабатывания»).
- `src/list.rs` — `Compiled`: `Names` по ключам, прочие правила с индексом по
  трём байтам самой длинной литеральной части (кандидаты по триграммам имени; регулярные
  выражения проверяются всегда), тексты для `$badfilter`, предупреждения со строкой. Формат на
  диске (`OAB2`): хеши с тегами по 8 байт, из которых `Names` собирается заново, и текст прочих
  правил (их разбор при чтении дешёв). Хеш содержимого —
  FNV-1a.
- `src/engine.rs` — `Engine` одной конфигурации: списки (`Arc<Compiled>`), профили клиентов,
  `verdict` (один `walk` на список; приоритет AdGuard Home), ответы на блокировку и
  `$dnsrewrite`, цели ответа (CNAME, A/AAAA).
- `src/runtime.rs` — `Shared` (живёт весь срок экземпляра): `ArcSwapOption<Engine>`, источники
  (`Loaded` по ключу «вид + URL/путь»: один источник компилируется один раз), статистика, журнал,
  пауза и остановка. `configure` сравнивает источники: те же остаются как есть, изменённые
  (`update`, `via`) получают новую задачу, но сохраняют скомпилированное; свои правила
  компилируются синхронно при изменении. Задача источника: сначала скомпилированный файл с
  диска (`stats.path/lists/<хеш ключа>.bin`, время — mtime), затем загрузка по расписанию или
  перечтение файла по `Watcher`; одинаковое содержимое не компилируется, компиляция — в
  `spawn_blocking`, затем `refresh` строит новый `Engine` и меняет его атомарно.
  `impl Filter` — проверка имени и ответа, запись статистики и журнала; `impl Veto` —
  `enforce_on_route`.
- `src/stats.rs` — счётчики по часам, по суткам — топы (до 1000 ключей в сутки, редкие
  вытесняются), списки, upstream'ы (запросы, время, без проверки); JSON на диск раз в 10 минут
  (`Shared::flush`) и при закрытии.
- `src/querylog.rs` — кольцо записей, файл JSON lines порциями (до 2000 строк или 10 минут),
  ротация на 8 МиБ, анонимизация адресов.
- `src/api.rs` — `ours_api::admin::Endpoints`: `status`, `stats`, `log`, `pause`, `stop`,
  `update`, `check`, `clear_stats`.

## Где модуль встречается с остальными

| Точка | Что | Где |
|---|---|---|
| `dns_filter` | `skip_adblock` у upstream'ов и `to` | `modules/dns/dns/src/syntax.rs` |
| `ours_dns_types::filter::Hook` | проверка имени до кэша, ответа после | `modules/dns/dns/src/router.rs` (`Gate`) |
| `ours_api::dispatch::Vetoes` | отказ соединению после правил маршрута | `modules/system/dispatch/src/lib.rs` (`route`) |
| `ours_api::admin::Admin` | `/api/v1/adblock/…` | `app/ui/src/api.rs` |
| `adblock` в загрузчике | секция верхнего уровня | `crates/native-config/src/entity.rs` |

## Память и скорость

`examples/match_cost.rs`: компиляция, память и время решения по именам из списка и случайным.
Реальные списки (AdGuard DNS filter, ~190 тыс. правил; OISD big, ~229 тыс.) занимают по
~3,4 МиБ, решение по двум спискам — около 2 мкс на имя на рабочей машине.

## Тесты

- `src/*` — разбор модификаторов, шаблоны, `$dnsrewrite`, формат на диске, статистика
  (суммы, хранение, перезапуск, вытеснение).
- `tests/rules.rs` — форматы с предупреждениями по строкам, семантика AdGuard Home
  (точные и суффиксные правила, приоритет, белые списки, `$badfilter`, `$client`, `$dnstype`,
  `$dnsrewrite`, ответ на блокировку, цели ответа), `.srs` против матчера sing-box.
- `tests/reload.rs` — экземпляр с `dns`: переключение `enabled` сохраняет DNS и скомпилированный
  список (`Arc::ptr_eq`), `skip_adblock` у правила и upstream'а, Admin API (статистика, журнал,
  проверка, пауза, остановка), клиенты, перезапуск с компилированным списком и статистикой с
  диска, `enforce_on_route`.
- `modules/dns/dns/tests/filter.rs` — хук: блокировка до кэша и upstream'а, кэш поверх,
  пропуск по upstream'у.
- `tests/dashboard/test_admin.py` — черновик `/api/v1/draft`, эндпоинты модуля через Admin API.
