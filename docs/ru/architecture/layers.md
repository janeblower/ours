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

Все проверяет `tests/layers.py`.

| Правило | Суть |
| --- | --- |
| П-1 | `libs/*` зависят только от `libs/*` (зависимости любого вида). |
| П-2 | `ours-api` зависит только от `libs/*` и короткого списка внешних крейтов; не от `ours-sniff`, `ours-net-info`, `ours-config`. |
| П-3 | `ours-config` зависит от `ours-api` и `libs/*`; `ours-api` от него не зависит. |
| П-4 | Порядок между модулями — их `requires`, который проверяет `Modules::new` при запуске бинаря: модуль без нужного ему модуля или цикл требований — ошибка сборки бинаря. Своего порядка крейты не задают (П-9). |
| П-5 | Крейт вне `modules/` и `app/` не зависит от модуля. |
| П-6 | `ours-config` читают модули, `ours-kernel`, `ours-native-config`, `app/*` и общие крейты из `CONFIG_READERS` (`ours-dns-types`, `ours-http`, `ours-http-config`, `ours-proto`, `ours-quic`, `ours-route-api`, `ours-tls-options`); список только сокращается. |
| П-7 | `quinn`, `quinn-proto` — только под `ours-quic` и `ours-quinn-ext`; `rustls`, `tokio-rustls` — только под `ours-tls13`, `ours-mod-tls` и `ours-quic`. Исключений нет. П-7 — об одной версии quinn, а не о границе: `ours-quic` реэкспортирует типы quinn, и модули и контракт транспортов пользуются ими как есть. |
| П-8 | Sans-IO кодеки `ours-wire` не берут `tokio`; адреса назначения читают и пишут только `ours-wire` и мост контракта к нему. |
| П-9 | Модуль зависит от крейта другого модуля только по ребру из `MODULE_EDGES`; устаревшая запись — ошибка, список только сокращается. Осталась одна постоянная запись: `clients` -> `wireguard`. |

Кроме одного ребра из П-9, модули не зависят от крейтов других модулей: то, что предлагает другой модуль,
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

Правило: библиотека зависит только от других крейтов `libs/` (и внешних крейтов). Что она ничего не
знает о проксировании, проверяет ревью: `layers.py` видит зависимости, а не то, что библиотека называет.

Поддерживается Linux. `ours-runtime` реализует доступ к состоянию хоста и работу с сокетами
через `ours-net-info` и `ours-net-sys`. Контракт описывает хост своими типами; в нём остаются
операции `splice`. Сборка под другую ОС останавливается на `compile_error!` в `ours-net-sys`.

## `crates/api` — контракт (`ours-api`)

Всё, о чём договариваются ядро и модули: описание модуля (`Module`, `Provide`), трейты
`Inbound`/`Outbound`/`RuleSet`/`Dns`/`Dispatch`, метаданные соединения, потоки и пакетные
потоки, декодированная конфигурация (`ours_api::config`), общие типы опций (`ours_config::options`),
реестр сервисов. См. [Контракт](contract/README.md).

Правило: `ours-api` зависит только от `libs/` и из внешних крейтов — только от `arc-swap`, `tokio` и
`tracing`; библиотеки под ним добавляют `bytes`, `libc`, `rustix` и `socket2` (`ours-net-sys`).
Всё, что тянет контракт, попадает в любую сборку, поэтому список (`API_EXTERNAL`) короткий.

`ours-api` — внутренний контракт, который меняется вместе с модулями в дереве. Общие типы
опций, декодеры и схемы блоков принадлежат модулям TLS, транспортов и mux. См.
[Типы компонентов](debt.md#ours-api-типы-компонентов-и-совместимость).

## `crates/config` и `crates/runtime`

`ours-config` разбирает конфигурацию: значения узлов, блоки, общие для сущностей, имена, в которые
они опускаются, помощники схемы для описания блоков модулями, значения по умолчанию и общие типы опций
(`ours_config::options`, `ours_config::dial`). Он выше `ours-api` и ниже модулей; его читают ядро,
`ours-native-config`, бинарник, модули и общие крейты из `CONFIG_READERS` (П-6). `ours-runtime` —
рантайм хоста и сокетов: прослушивание, раскладка шардов и реализация `Host`. В нём же бюджет окон
QUIC, который ядро обновляет, а QUIC-эндпоинты отслеживают. Им пользуются ядро и входы.

## `crates/kernel` — микроядро (`ours-kernel`)

Проверяет список модулей бинарника, строит из `Config` граф компонентов, план reload, экземпляр
(`Instance`) и шарды (`Runtime`). Само не знает ни одного протокола: всё получает через
`Provide` модулей. Исключения намеренные: неявный выход `direct`, когда выходов нет, секция `ntp` по
имени, типизированные поля `route`, бюджет окна QUIC и zerocopy из `RuntimeOptions`. См.
[Ядро](kernel/README.md).

Ядро зависит от `ours-api`, `ours-config`, `ours-runtime` и `libs/`.

## `modules/` — модули (`ours-mod-*`)

Каждый крейт под `modules/<группа>/<имя>` называется `ours-mod-*` и экспортирует одну или несколько
констант `ours_api::Module`: `MODULE`, а у протокола — `INBOUND` и `OUTBOUND`. Группы каталогов:
`system` (dispatch, dial, tls, cache, ntp), `transports`, `protocols`, `routing` (router, group,
rule-process), `dns` (dns, adblock), `config` (subscriptions, clients).
Описание по модулю —
[Модули](modules/README.md).

Правила:

- модуль не зависит от `ours-kernel`;
- модуль не зависит от крейта другого модуля: тип он берёт из контрактов нижних модулей (см.
  ниже), а реализацию — из `Context::services` или `Extensions`. Единственное постоянное исключение — `clients` → `wireguard` (клиентские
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
фабрику диалеров. Общие крейты: `ours-transport-api`, `ours-tls-options`, `ours-proto` (что делят
протокольные модули: `h2`, `http`, `socks`, `http1`, `users`, `fallback`, `decoy`).

## `app/` — бинарник и UI

`app/ours` собирает всё вместе: список модулей `LIST` под features
(`app/ours/src/modules.rs`), команды (`run`, `check`, `explain`, `format`, `schema`, `clean`, `tools`, `client`, …), цикл
reload по сигналу, `--watch`, подпискам и Admin API. `app/ui` — Admin API и дашборд. Только
крейты под `app/` могут зависеть от `ours-kernel`. См. [Сборка бинарника](build.md).

## Как правила проверяются

| Проверка | Где | Что ловит |
| --- | --- | --- |
| `tests/layers.py` | `cargo metadata --no-deps` | правила зависимостей, список ниже |
| `a_module_requires_the_modules_its_crate_depends_on` | `app/ours/src/modules.rs` | модуль, чей крейт зависит от крейта другого модуля, не указал его в `requires` (опциональная зависимость учитывается, только если её модуль в сборке) |
| `const _: () = assert!(requires_are_listed(LIST))` | `app/ours/src/modules.rs` | feature включает модуль без того, что он требует: сборка не компилируется |
| `Modules::new` | `crates/kernel/src/modules.rs` | дубли имён и ключей, отсутствующие `requires`, расширение чужой точки без `requires`, цикл, нет диспетчера — см. [Порядок модулей](kernel/modules.md) |

`tests/layers.py` ловит:

- `libs/` → что-либо вне `libs/`;
- `ours-api` → модуль; внешний крейт вне `API_EXTERNAL` под `ours-api`, в том числе через
  библиотеки;
- `ours-kernel` → что-либо кроме `ours-api`, `ours-config`, `ours-runtime` и `libs/`;
- кто-либо вне `app/` → `ours-kernel`;
- крейт `ours-mod-*` не под `modules/`, и наоборот;
- обычную или build-зависимость между крейтами модулей вне `MODULE_EDGES` и запись
  `MODULE_EDGES` без такой зависимости;
- возврат удалённого крейта `ours-singbox-convert`;
- обход правил или записанные условия снова в `ours-api`;
- `tokio` под `ours-wire`;
- `quinn`, `quinn-proto` или `h3-quinn` вне `ours-quic`/`ours-quinn-ext` (любой вид, без
  исключений);
- `rustls` или `tokio-rustls` обычной или build-зависимостью вне
  `ours-tls13`/`ours-mod-tls`/`ours-quic`.

Таблицу «модуль → модули, от крейтов которых зависит его крейт» строит `build.rs` бинарника
(`uses.rs`) из `[dependencies]` манифестов; подробно в [Сборка бинарника](build.md).

Для `libs/` `layers.py` проверяет зависимости любого вида, включая dev и build; остальные
правила — обычные и build-зависимости (dev-зависимость модуля на `ours-testkit`, другой модуль или
ядро в тестах допустима, см. [Слои тестируются через полный экземпляр](debt.md#слои-тестируются-через-полный-экземпляр)).
Порядок крейтов под `crates/` правилами сверх перечисленных не задан: см.
[Общие крейты на рантайме](debt.md#общие-крейты-на-рантайме).
