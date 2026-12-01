[English](../../architecture/layers.md) | Русский

# Слои

Репозиторий — один Cargo workspace. Крейты разложены по каталогам по роли, и роль определяет,
от чего крейт вправе зависеть.

```text
app/ours, app/ui          бинарник и Admin API/дашборд
        │
        ├── crates/kernel (ours-kernel)       микроядро
        │        │
        ├── modules/<группа>/<имя> (ours-mod-*)   модули
        │        │
        ├── crates/* вспомогательные        ours-relay, ours-tracker, ours-quic, ...
        │        │
        └── crates/api (ours-api)             контракт
                 │
              libs/*                          библиотеки без знания о прокси
```

Стрелки идут сверху вниз: верхний слой может зависеть от нижних, обратного нет.

## Правила по номерам

Все проверяет `tests/layers.py` (номера используются в коде и заметках рефакторинга).

| Правило | Суть |
| --- | --- |
| П-1 | `libs/*` зависят только от `libs/*` (зависимости любого вида). |
| П-2 | `ours-api` зависит только от `libs/*` и короткого списка внешних крейтов; не от `ours-sniff`, `ours-net-info`, `ours-config`. |
| П-3 | `ours-config` зависит от `ours-api` и `libs/*`; `ours-api` от него не зависит. |
| П-4 | У каждого крейта под `modules/` есть уровень (M1-M7 ниже); модуль зависит от нижних уровней, от своего вложенного крейта опций (`tls` -> `tls/options`, `mux` -> `mux/options`) или по ребру внутри уровня, внесённому в список с причиной. Модуль без уровня — ошибка. `SAME_LEVEL` пуст: рёбер внутри уровня нет. |
| П-5 | Крейт вне `modules/` и `app/` не зависит от модуля. |
| П-6 | `ours-config` читают модули, `ours-kernel`, `ours-native-config`, `app/*` и общие крейты из `CONFIG_READERS` (`ours-dns-types`, `ours-http`, `ours-http-config`, `ours-proto`, `ours-quic`, `ours-route-api`, `ours-tls-options`); список только сокращается. |
| П-7 | `quinn`, `quinn-proto` — только под `ours-quic` и `ours-quinn-ext`; `rustls`, `tokio-rustls` — только под `ours-tls13`, `ours-mod-tls` и `ours-quic`. Исключений нет. |
| П-8 | Sans-IO кодеки `ours-wire` не берут `tokio`; адреса назначения читают и пишут только `ours-wire` и мост контракта к нему. |
| П-9 | Модуль зависит от крейта другого модуля только по ребру из `MODULE_EDGES`; устаревшая запись — ошибка, список только сокращается. Осталась одна постоянная запись: `clients` -> `wireguard`. |

## Уровни модулей

Снизу вверх. Модуль вправе зависеть (normal и build) только от нижних уровней.

| Уровень | Модули | Может зависеть от |
| --- | --- | --- |
| M1 базовые сервисы | `system/tls` (+`tls/options`), `system/dial`, `system/cache` | - |
| M2 сервисы | `system/dispatch`, `system/ntp` | M1 |
| M3 база транспортов | `transports/transport` | M1-M2 |
| M4 транспорты | `transports/{ws, grpc, http, httpupgrade, xhttp}` | M1-M3 |
| M5 мультиплексор | `protocols/mux` (+`mux/options`) | M1-M4 |
| M6 протоколы, DNS, маршрутизация | `protocols/*` кроме `mux`, `dns/*`, `routing/*` | M1-M5 |
| M7 конфигурация | `config/{subscriptions, clients}` | M1-M6 |

На деле модули не зависят от крейтов других модулей вовсе (П-9): то, что предлагает нижний уровень,
передаётся типом через контракт или общий крейт, а реализация приходит во время работы из `Services`
или `Extensions`. Тесты собирают компонент из собственного `Context` и берут реализацию нижнего
модуля dev-зависимостью — правила её не ограничивают.

## `libs/` — библиотеки

Переиспользуемые части без понятия «соединение», «inbound», «конфигурация sing-box»: YAML/JSON
(`ours-yaml`, `ours-json`), кодек опций (`ours-codec`, `ours-codec-derive`), DNS-сообщения
(`ours-dns-wire`), HTTP/2 и HTTP-клиент (`ours-h2`, `ours-http-client`), TLS 1.3 с REALITY и uTLS
(`ours-tls13`, `ours-ktls-sys`), сниффинг (`ours-sniff`), формат `.srs` (`ours-srs`), сокеты Linux
(`ours-net-sys`, `ours-sys`, `ours-net-info`), пулы буферов (`ours-bufpool`), журнал на диске (`ours-journal`),
`ours-atomic64` и др. Подробно — [Библиотеки](libs/README.md).

Правило: библиотека зависит только от других крейтов `libs/` (и внешних крейтов).

Поддерживается Linux. `ours-runtime` реализует доступ к состоянию хоста и работу с сокетами
через `ours-net-info` и `ours-net-sys`. Контракт описывает хост своими типами; в нём остаются
операции `splice`. Сборка под другую ОС останавливается на `compile_error!` в `ours-net-sys`.

## `crates/api` — контракт (`ours-api`)

Всё, о чём договариваются ядро и модули: описание модуля (`Module`, `Provide`), трейты
`Inbound`/`Outbound`/`RuleSet`/`Dns`/`Dispatch`, метаданные соединения, потоки и пакетные
потоки, декодированная конфигурация (`ours_api::config`), общие типы опций (`ours_config::options`),
реестр сервисов. См. [Контракт](contract/README.md).

Правило: `ours-api` зависит только от `libs/` и из внешних крейтов — только от `arc-swap`, `bytes`,
`tokio`, `tracing`. Всё, что тянет контракт, попадает в любую сборку, поэтому список короткий.

`ours-api` — внутренний контракт, который меняется вместе с модулями в дереве. Общие типы
опций, декодеры и схемы блоков принадлежат модулям TLS, транспортов и mux. См.
[Типы компонентов](debt.md#ours-api-типы-компонентов-и-совместимость).

## `crates/config` и `crates/runtime`

`ours-config` разбирает конфигурацию: значения узлов, блоки, общие для сущностей, имена, в которые
они опускаются, помощники схемы для описания блоков модулями, значения по умолчанию и общие типы опций
(`ours_config::options`, `ours_config::dial`). Он выше `ours-api` и ниже модулей; его читают ядро,
`ours-native-config`, бинарник, модули и общие крейты из `CONFIG_READERS` (П-6). `ours-runtime` —
рантайм хоста и сокетов (прослушивание, раскладка шардов, бюджет окон QUIC, менеджер подписок) для
ядра и входов.

## `crates/kernel` — микроядро (`ours-kernel`)

Проверяет список модулей бинарника, строит из `Config` граф компонентов, план reload, экземпляр
(`Instance`) и шарды (`Runtime`). Само не знает ни одного протокола: всё получает через
`Provide` модулей. См. [Ядро](kernel/README.md).

Ядро зависит от `ours-api`, `ours-runtime` и `libs/`. Ядро и входы используют
`ours-runtime` для приёма соединений и размещения задач по шардам. Этот же крейт реализует
`Host` и хранит бюджет окон QUIC, который ядро обновляет, а QUIC-эндпоинты отслеживают.

## `modules/` — модули (`ours-mod-*`)

Каждый крейт под `modules/<группа>/<имя>` называется `ours-mod-*` и экспортирует константу
`MODULE: ours_api::Module`. Группы каталогов:
`system` (dispatch, dial, tls, cache, ntp), `transports`, `protocols`, `routing` (router, group,
rule-process), `dns`, `config` (subscriptions).
Описание по модулю —
[Модули](modules/README.md).

Правила:

- модуль не зависит от `ours-kernel`;
- модуль не зависит от крейта другого модуля. Что предлагает нижний модуль, берётся по типу: из
  контракта (`ours_api::{dial, tls, mux, cache}`), из `ours-config` (типы опций и типажи фабрик:
  `dial`, `mux`, `cache`) или из общего крейта (`ours-transport-api`, `ours-tls-options`,
  `ours-proto`, в том числе `ours-proto::h2`), а реализацию даёт `Context::services` или
  `Extensions`. Единственное постоянное исключение — `clients` → `wireguard` (клиентские
  конфигурации читаются и пишутся в wg-quick-формате конечной точки); оно записано в
  `MODULE_EDGES` в `tests/layers.py` с причиной, и такая зависимость обязана быть в `requires`;
- крейт под `modules/` обязан называться `ours-mod-*`, и наоборот.

## `crates/*` — вспомогательные крейты

Не модули (у них нет `MODULE`) и не библиотеки (знают контракт): `ours-relay` (перекачка данных,
UDP NAT), `ours-tracker` (живые соединения), `ours-uot` (UDP-over-TCP), `ours-quic` (QUIC-эндпоинты
hysteria/hysteria2/tuic), `ours-transport-api` (контракт транспорта), `ours-http` (HTTP-клиент для загрузок), `ours-http-config` (опции HTTP-клиента), `ours-dns-types` (типы DNS,
общие для router и dns), `ours-native-config` (загрузчик YAML), `ours-auto-nft` (`auto_nft` для
tproxy), `ours-testkit` (для тестов). См. [Вспомогательные крейты](crates/README.md).

`layers.py` для них проверяет запреты на `ours-kernel` и на крейты модулей: то, что им нужно от
модуля, приходит через контракт (`ours-http` — TLS-клиенты, `ours_api::tls`; `ours-quic` — диалер,
`ours_api::udp`).

Контракты нижних модулей лежат в `ours-api` и `ours-config`: `ours_api::dial` (диалер и таблица
соединений), `ours_api::tls` (TLS-клиенты и серверы над потоком, TLS для QUIC), `ours_api::mux`
(мультиплексор), `ours_api::cache` (кэш-файл) и методы `Dispatch` `inject` и `inject_packet` (передать
поток или датаграмму входу по метке без сокета); `ours_config::{dial, options}` несут типы опций и
трейты фабрик. Общие крейты: `ours-transport-api` (контракт транспорта), `ours-proto` (что делят
протокольные модули: `h2`, `http`, `socks`, `http1`, `users`, `fallback`, `decoy`), `ours-quic`
(единственный крейт, достающий `quinn`), `ours-testkit` (загрузка конфигурации и сокеты для тестов).

## `app/` — бинарник и UI

`app/ours` собирает всё вместе: список модулей `LIST` под features
(`app/ours/src/modules.rs`), команды `run`/`check`/`explain`/`schema`/`auto-nft`, цикл
reload по сигналу, `--watch`, подпискам и Admin API. `app/ui` — Admin API и дашборд. Только
крейты под `app/` могут зависеть от `ours-kernel`. См. [Сборка бинарника](build.md).

## Как правила проверяются

| Проверка | Где | Что ловит |
| --- | --- | --- |
| `tests/layers.py` | `cargo metadata --no-deps` | `libs/` → не-`libs/`; `ours-api` → модуль или внешний крейт вне списка; `ours-kernel` → что-то кроме `ours-api`/`ours-runtime`/`libs/`; кто-либо вне `app/` → `ours-kernel`; крейт `ours-mod-*` не под `modules/` и наоборот; обычная или build-зависимость между крейтами модулей вне `MODULE_EDGES` (и запись `MODULE_EDGES` без такой зависимости; вложенный крейт опций того же модуля не считается); возврат удалённых `ours-config`/`ours-singbox-convert`; обход правил или записанные условия снова в `ours-api`; `tokio` под `ours-wire`; `quinn`, `quinn-proto` или `h3-quinn` вне `ours-quic`/`ours-quinn-ext` (любой вид; единственное исключение, `ours-mod-dns` → `h3-quinn` для фичи `h3`, — в `QUIC_EXCEPTIONS`), `rustls` или `tokio-rustls` обычной или build-зависимостью вне `ours-tls13`/`ours-mod-tls`/`ours-quic` |
| `a_module_requires_the_modules_its_crate_depends_on` | `app/ours/src/modules.rs` | модуль, чей крейт зависит от крейта другого модуля, не указал его в `requires` (опциональная зависимость учитывается, только если её модуль в сборке) |
| `const _: () = assert!(requires_are_listed(LIST))` | `app/ours/src/modules.rs` | feature включает модуль без того, что он требует: сборка не компилируется |
| `Modules::new` | `crates/kernel/src/modules.rs` | дубли имён и ключей, отсутствующие `requires`, расширение чужой точки без `requires`, цикл, нет диспетчера — см. [Порядок модулей](kernel/modules.md) |

Таблицу «модуль → модули, от крейтов которых зависит его крейт» строит `build.rs` бинарника
(`uses.rs`) из `[dependencies]` манифестов; подробно в [Сборка бинарника](build.md).

Для `libs/` `layers.py` проверяет зависимости любого вида, включая dev и build; остальные
правила — только обычные зависимости (dev-зависимость модуля на `ours-testkit` или ядро в тестах
допустима).
