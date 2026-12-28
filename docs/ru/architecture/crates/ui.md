[English](../../../architecture/crates/ui.md) | Русский

# ui (`app/ui`)

`app/ui` (пакет `ours-ui`) — Admin API работающего процесса и браузерный дашборд рядом с ним.
Включается флагом `--dashboard <loopback IP:port>` команды `run` или секцией `admin.listen`
(флаг важнее). Пользовательская сторона —
в [usage](../../usage/README.md).

## Почему не модуль

- Модуль не может зависеть от `ours-kernel` (`tests/layers.py`: только крейты `app/`). API же
  работает с экземпляром ядра целиком: `preview_reload`, `reload`, `dial_table`, `rules`,
  трекер соединений — это `ours_kernel::Instance`, а не точка контракта.
- Модули живут внутри конфигурации и пересобираются при reload. API управляет самим reload
  (apply, rollback) и должен переживать его.
- Что зависит от состава сборки (протоколы, подписки, лог), бинарник одалживает API через трейт
  `Host` (`app/ui/src/lib.rs`): `version`, `modules`, `explain`, `explain_dns`, `listening`, `listen`,
  `events`, `load`, `subscriptions`, `update_subscriptions`, `clients`, `apply`. Реализация — `Admin` в
  `app/ours/src/main.rs`.
- Секция `admin` и её часть схемы всё же регистрируются так же, как у модуля: `ui::MODULE`
  (`Provide::Section`, `Provide::Schema`) стоит в `LIST` бинарника перед модулями, описывающими
  части схемы, поэтому часть сохраняет своё место в `ours schema`.

## Features

```toml
default = ["api", "dashboard"]
api = ["dep:ours-native-config", "dep:subtle", "dep:ours-route-api", "dep:ours-tracker", "dep:argon2", "dep:base64", "dep:hmac", "dep:sha2", "dep:flate2"]
dashboard = ["api"]
```

`api` — HTTP Admin API на loopback, `dashboard` добавляет рядом статику дашборда.
В бинарнике: `api = ["ui/api"]`, `dashboard = ["api", "ui/dashboard"]` (в `default`).
Без `api` компилируется `app/ui/src/disabled.rs` — необитаемые заглушки тех же имён
(`Request`, `Requests`, `State`, `listen`): бинарник собирается одинаково, а `--dashboard`
сообщает, что API в сборке нет. С `api`, но без `dashboard`, API работает, а статика не
отдаётся.

## Транспорт (`app/ui/src/http.rs`)

- Слушает только loopback; иначе ошибка с советом про SSH-туннель.
- Без `admin.users` — токен: 32 байта из `/dev/urandom` в hex; URL
  `http://<addr>/#token=<token>` печатается в stderr. Если systemd направляет stderr в журнал,
  в адресе нет токена. Каждый `/api/*` требует
  `Authorization: Bearer <token>`.
- С `admin.users` (`app/ui/src/auth.rs`) — HTTP Basic или токен сеанса на каждом `/api/*`; токен
  запуска не принимается. `401` несёт `WWW-Authenticate: Basic realm="ours"`, а для запроса с
  `X-Ours-Page` или bearer-токеном — `Bearer`: окно браузера закрыло бы форму страницы. Пароль сверяется с
  хешем argon2id в `spawn_blocking` под семафором на одну проверку; неизвестное имя сверяется с
  хешем-приманкой той же цены. Удача запоминается как HMAC-SHA256 заголовка (ключ процесса) →
  роль, на 10 минут, до 64 записей; отказ отвечает через секунду и пишется в журнал раз в минуту
  (как `ours_runtime::listen::refused`). Роль `metrics` — только `GET /api/v1/metrics`, иначе `403`.
- `POST session` и `session/close` обслуживает задача самого соединения. Сеанс хранится по HMAC
  токена вместе с записью пользователя; каждый запрос сверяет её с текущим списком, поэтому
  вернувшаяся конфигурация возвращает и свои сеансы.
- `Requests::configure` принимает пользователей новой конфигурации и сбрасывает запомненное;
  бинарник зовёт его после `SIGHUP`, `--watch` и применения из API (`admin_reloaded` в
  `main.rs`), а при смене `admin.listen` открывает новый слушатель через `Requests::moved`: токен
  запуска, ключ HMAC и сеансы живут столько, сколько процесс, а не слушатель. `Requests` при сбросе
  останавливает свой слушатель.
- Только HTTP/1.1; `Host` — адрес слушателя, `localhost` или loopback-адрес с любым портом
  (SSH-туннель), имя, указывающее на loopback, — нет (DNS rebinding); `Origin` (если есть) —
  `http://<Host>`; `GET /` с чужим `Host` — HTML-страница с командой `ssh -L`;
  повторные заголовки, `Transfer-Encoding` — отказ; голова ≤ 16 КиБ, тело ≤ 2 МиБ; методы
  `GET`/`POST`; не больше 32 соединений (лишнее получает `503` и закрывается), таймаут 15 с.
- Статика (`/`, `/app.js`, `/style.css`, `/favicon.svg`) встроена в сжатом виде `build.rs`:
  он собирает её из `app/ui/web/` (TypeScript, SolidJS 2, Vite) с помощью Bun каждый раз, когда cargo видит там
  изменения; результат остаётся в каталоге сборки cargo. `bun run dev` отдаёт страницу,
  а `/api` проксирует на `OURS_ADMIN` (по умолчанию `http://127.0.0.1:9090`); `bun --bun run check` проверяет типы (tsrs), правила oxlint
  и формат (oxfmt). Типы ответов API — в `web/src/types.ts`.
- Ответ длиннее 1 КиБ сжимается (gzip, уровень 1), если клиент прислал `Accept-Encoding` с gzip;
  от 32 КиБ — в `spawn_blocking`, не в потоке сигнального цикла.
- Принятые запросы идут в очередь на 16 (`Requests`); переполнение — `503`.

## API (`app/ui/src/api.rs`)

Версия 1 под `PREFIX = "/api/v1/"`; `status` отдаёт `api: 1` и сборку (`Host::version`). Путь
вне префикса — `404` с подсказкой. Схема ответов — OpenAPI
[`docs/usage/admin-api.json`](../../../usage/admin-api.json); `test_admin.py` сверяет с ней живые
ответы, так что поле, убранное из ответа, но оставшееся в схеме, роняет тест.

Запросы исполняются в сигнальном цикле бинарника (`next_admin` в `main.rs`), поэтому применение
из API, `SIGHUP`, `--watch` и обновление подписок никогда не перемешиваются. Что ждёт сеть, из
цикла вынесено: `probe` берёт `Arc` группы из `dial_table` и ждёт пробу в своей задаче
(`tokio::spawn`), отвечая через тот же `oneshot`. Каждый `POST`, кроме `subscriptions/update`,
`clients/*` и запросов модулей, несёт `revision`; не та — `409 conflict`, неизвестный путь —
`404`, остальные ошибки — `400` (функция `status`).

| Путь (после `/api/v1/`) | Что делает |
|---|---|
| `GET status` | версия API и сборки, ревизия, модули с API, `can_rollback`/`can_save`/`saved`, действующий адрес, проба, ошибка файла |
| `GET config` | текст, декодированная конфигурация (`ours_native_config::runtime`), объекты, граф |
| `GET connections`, `groups`, `events` | живые ресурсы, которые дашборд опрашивает раз в 2 с; `config` — только при смене ревизии |
| `GET metrics` | текст Prometheus (`ours_metrics::render`); единственный путь, который может читать роль `metrics` |
| `GET subscriptions`, `POST subscriptions/update` | состояние подписок, загрузка в фоне |
| `POST preview` | полная проверка сборщиком без открытия listener'ов и проб: план, влияние на соединения, на людей и на вход (`app/ui/src/preview.rs`) |
| `POST apply`, `rollback`, `reload` | reload на новый текст / на предыдущий, загруженный заново / на файл |
| `POST confirm` | кончает пробу после `apply` с `confirm`; по истечении срока цикл в `main.rs` сам зовёт `State::end_trial`, без запроса |
| `POST save` | записать текст в файл, если конфигурация пришла ровно из одного обычного файла; прежний текст сначала уходит в `.bak` (`ours_journal::journal::replace_like`) |
| `GET disk` | файл, каков он сейчас |
| `POST route` | симуляция маршрута на активных правилах (`walk_limited`), без сети |
| `POST select`, `probe` | выбор в селекторе, разовая проба группы (вне цикла) |
| `POST dns` | куда пойдёт DNS-запрос (`Host::explain_dns`): маршрутизатор работающего экземпляра, второй не строится |
| `POST close` | закрыть соединения по id |
| `POST edit`, `move`, `draft` | правка YAML-текста на месте (`ours_native_config::replace_object`, `set`, `insert`, `remove` и др.), не применяя |
| `POST locate` | место пути в тексте (`ours_native_config::position`) |
| `POST generate` | ключи для входа REALITY, из модуля `clients` |
| `GET clients`, `POST clients/{add,remove,export}` | модуль [`clients`](../modules/clients.md) через `Host::clients`: изменённый `config_file` бинарник пишет сам, и API применяет тот же YAML заново; изменённый YAML API применяет и сохраняет (`save`), если активная конфигурация была сохранена, иначе — предупреждение. Ответы с приватным ключом — только за токеном, как весь `/api/*` |
| `<модуль>/<путь>` | `ours_api::admin::Admin`: запросы модулей (сейчас `adblock`) |

Ресурсы опрашиваются, а не передаются потоком; `connections` не разбит на страницы; ошибка — текст и
HTTP-статус.

## Кто использует

Только бинарник `app/ours`. Зависимости: `ours-api`, `ours-kernel`, `ours-config`, `ours-codec`,
`ours-clock`, `ours-runtime`, `ours-metrics`, `ours-json`, `tokio`, `tracing`; под `api` также
`ours-native-config`, `ours-route-api`, `ours-tracker`, `subtle` и `argon2`, `hmac`, `sha2`, `base64`
(RustCrypto, MIT OR Apache-2.0), `flate2`.

## Тесты

Юнит-тесты в `src/`; интеграционные тесты в `app/ui/tests/`; fuzz-цели в `app/ui/fuzz/` (`request`,
`credentials`, `accept_encoding`). Тесты чёрного ящика и браузерные — в `tests/dashboard/`, см.
[Дашборд](../testing/dashboard.md).
