[English](../../../architecture/testing/dashboard.md) | Русский

# Дашборд: `tests/dashboard`

Admin API и браузерный дашборд ([ui](../crates/ui.md)) проверяются чёрным ящиком: Python —
HTTP-контракты, `.mjs` — настоящий браузер через Chrome DevTools Protocol.

## Python

- `test_admin.py` — контракты API против живого процесса: пишет конфигурацию (функция
  `config()` — SOCKS-inbound на loopback, исходящие, группы), запускает
  `OURS_BINARY run -c <файл> --dashboard 127.0.0.1:<порт>` и проверяет: авторизация, `Host`,
  `Origin`, CSP статики; лимиты и smuggling сырого HTTP; симуляция маршрута на активных
  правилах; правка объекта без изменения остального YAML и активной конфигурации; preview,
  apply, rollback; конфликт ревизий; селектор и закрытие соединения; сохранение и внешний
  reload; историю событий; UDP-наблюдение; пробы групп настоящими HTTP-проверками; версию API
  и `404` на пути без версии; соответствие ответов схеме `docs/usage/admin-api.json`; что
  долгая проба не задерживает остальные запросы.
- `test_demo.py` — данные демо сверяются с настоящим движком маршрутизации (`explain` CLI),
  для `example.yaml` и `diagram.yaml`.

```sh
python3 tests/run.py -- python3 tests/dashboard/test_admin.py
python3 tests/run.py -- python3 tests/dashboard/test_demo.py
```

`OURS_BINARY` по умолчанию — `debug/ours` в `$CARGO_TARGET_DIR`, а без неё — в `target/` корня
репозитория.

## Демо: `demo.py`

Только для чтения: без прокси-listener'ов, TPROXY и инъекции пакетов. Соединения и счётчики
синтетические, трассы правил — от настоящего `explain` против закреплённых снимков rule-set
(`tests/dashboard/rule-sets/`: исходники `*.json`, скомпилированные `*.srs` и их хеши в
`snapshots.json`). Отдаёт статику из
`app/ui/assets` и читающие ресурсы `/api/v1/` (`status`, `config`, `connections`, `groups`,
`events`, `subscriptions`); изменяющие запросы, кроме `/api/v1/route`, — `403`.

```sh
python3 tests/dashboard/demo.py [--binary …] [--config tests/dashboard/example.yaml] [--port 9091]
```

Печатает `DEMO …: http://127.0.0.1:<порт>/#token=<токен>`.

## Браузер (`.mjs`)

`test_browser.py` запускает все сценарии из таблицы ниже, в CI тоже. Он поднимает headless
Chromium с временным профилем и для каждого сценария — новый процесс `ours` с конфигурацией из
таблицы или `demo.py`. Нужны
Node со встроенным WebSocket, Chromium и собранный `ours` с дашбордом.

Сценарии читают и меняют состояние страницы через имена из `page.mjs` (`state`, `tab()`,
`selectObject()`, `setSource()`…): они ставятся до загрузки страницы поверх модулей, которые
дашборд отдаёт как `window.ours` только странице, которая до загрузки задала
`window.oursChecks`, и после каждой записи применяют изменения к DOM. `page.mjs`
ставит дашборду русский язык (`dashboard-lang`), если язык ещё не сохранён: сценарии проверяют
русские тексты.

```sh
python3 tests/run.py -- python3 tests/dashboard/test_browser.py
```

Если Chromium находится вне `PATH`, укажите `CHROMIUM_BINARY`. `OURS_BINARY` и
`CARGO_TARGET_DIR` работают так же, как в проверках Python. Один сценарий можно запустить
и вручную:

1. Запустить headless Chromium с `--remote-debugging-port=18773` (адрес CDP можно сменить
   `CDP_URL`, по умолчанию `http://127.0.0.1:18773/json`).
2. Запустить объект проверки и записать напечатанный им URL с токеном в файл
   `DASHBOARD_URL_FILE` (по умолчанию `/tmp/dashboard-live-url`). Скрипты URL и токен не печатают.
3. `node tests/dashboard/<сценарий>.mjs`. Скриншоты — в `ARTIFACT_DIR`
   (по умолчанию `/tmp/dashboard-browser-evidence`).

| Сценарий | Против чего | Что проверяет |
|---|---|---|
| `demo-browser.mjs` | `demo.py` с `example.yaml` | метка демо, DNS-правила, раскладка без перекрытий, изменения запрещены |
| `direction-drag.mjs` | `demo.py` с `example.yaml` | направление графа, все рёбра, перетаскивание фона |
| `diagram.mjs` | `demo.py --config tests/dashboard/diagram.yaml` | правила в исходном порядке, DNS hijack, fakeip, finals |
| `browser.mjs` | живой `run -c <конфиг test_admin> --dashboard` | редактор, черновик, preview → apply, соединения и их трасса, мобильная ширина |
| `basic-auth.mjs` | живой `run` с `admin.users` (`ADMIN_USER`/`ADMIN_PASSWORD`, по умолчанию `admin`/`secret`) | Basic-аутентификация вместо токена |
| `graph-theme.mjs` | живой `run … --dashboard` | сетка блоков, расположение групп, выбор селектора, панорамирование |
| `diagram-edit.mjs` | живой `run … --dashboard` | правка правил и DNS-серверов как черновик, apply, rollback |
| `connections.mjs` | живой `run … --dashboard` с длинным назначением или тегом выхода | таблица соединений на 1280 и 390 px и при ~4350 соединениях |
| `draft-offline.mjs` | живой `run … --dashboard` | состояние «нет связи» и уход с изменённым черновиком |
| `texts.mjs` | живой `run … --dashboard`, правило `domain_suffix: blocked.test` → `to: block`, два соединения через SOCKS: открытое и на `blocked.test:443` | тексты сервера по-русски, длительности и ссылки событий |
| `first-open.mjs` | живой `run … --dashboard` без `admin.users` | форма входа, допустимые хосты и порты |
| `phone.mjs` | живой `run … --dashboard` (применяет участника группы с длинным тегом) | никакой прокрутки вбок на 390 px |
| `graph-zoom.mjs` | живой `run … --dashboard` (большой конфиг только черновиком) | вписывание и масштаб большого графа |
| `graph-groups.mjs` | живой `run … --dashboard` (применяет группы из восьми участников: `manual`, `delay` с `pick: 3` и `pick: 7`, пробы — к локальному HTTP-серверу сценария) | свёрнутые и раскрытые группы, сохранённые масштаб и положение |
| `config-errors.mjs` | живой `run … --dashboard` | ошибка с позицией ведёт к своей строке в редакторе |
| `keyboard.mjs` | живой `run … --dashboard` с открытым соединением | Esc в панели соединения и в легенде, состояние связи на телефоне, выход, `window.ours` только для проверок |
| `tabs.mjs` | живой `run … --dashboard`, `FREE_PORT` для входа vless | вкладка «Клиенты» со ссылками входа vless, вкладка Adblock от списка правил, откат |

- Дашборд спрашивает подтверждение при уходе со страницы с изменённым черновиком. Сценарий,
  который оставляет черновик изменённым после ввода с клавиатуры или мыши через CDP, задержит
  навигацию следующего; сценарии заканчиваются с черновиком, равным активной конфигурации.
- Вид графа (масштаб, положение, раскрытые группы) сохраняется в `localStorage` источника
  страницы при уходе с неё. У живых сценариев свой порт на каждый процесс, у демо — общий
  `9091`: сценарий, которому нужно вписывание по умолчанию, вызывает `fitGraph()` или очищает
  `localStorage` (`Storage.clearDataForOrigin`).
- `graph-checks.mjs` — не сценарий, а помощники геометрии графа, внедряемые в страницу.
- Для живых сценариев — **свежий процесс на каждый**: они меняют конфигурацию (apply,
  rollback), следующий должен начать с исходной.
- `browser.mjs` требует хотя бы одного живого соединения: до запуска пустить трафик через
  SOCKS-inbound конфигурации (например, `curl --socks5 127.0.0.1:<порт> …`), иначе вкладке
  соединений нечего показать.
