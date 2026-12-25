[English](../../../architecture/modules/subscriptions.md) | Русский

# `subscriptions`

Подписки: читает серверы из share-ссылок, JSON Xray и YAML Clash (в base64 или без) и
превращает их в outbound'ы `<подписка>/<сервер>` нативной схемы; во время работы держит
актуальное содержимое и перезагружает конфигурацию при его изменении.

| | |
|---|---|
| Крейт | `ours-mod-subscriptions`, `modules/config/subscriptions` |
| Feature бинарника | `subscriptions` (модуль в списке, `runtime`); форматы `sub-links`, `sub-xray`, `sub-clash` |
| Features крейта | `links`, `xray`, `clash` (`saphyr-parser`), `runtime` (`ours-tls-options`, `ours-http`, `ours-net-sys`, `tokio`, …), `cache` (`ours-journal`: сохранённые подписки; включает `cache` бинарника) |

Крейт подключён к бинарнику безусловно (без default features), а `MODULE` попадает в список
только с feature `subscriptions`.

## `requires`

`tls`, `cache`, `dial` — загрузка идёт через outbound'ы и DNS действующей конфигурации
(`DialTable`) с TLS из фабрики `ours_tls_options::Tls`, последнее содержимое хранится в каталоге файла кеша
(`<scope>/subscription/<name>`, путь из `CacheFileOptions`); эти файлы модуль ведёт сам, поэтому
от `ours-mod-cache` не зависит.

## `provides`

- `Provide::Section { key: "subscriptions" }` — настройки подписок.
- `Provide::Source { section: "subscriptions", expand: config::expand }` — серверы подписки
  как outbound'ы: переименование, фильтры, патчи; каждый проверяется как обычный outbound
  модулем своего протокола при загрузке.
- `Provide::Unit(runtime::Follow)` (только с `runtime`) — `build` собирает `Reach` (`DialTable`,
  DNS, `Tls`, опции кеша), `commit` передаёт его менеджеру; `close` останавливает.

Синтаксис: [`subscriptions`](../../usage/config/subscriptions/README.md).

## Зависимости

`ours-http`, `ours-tls-options`, `ours-journal`, `ours-net-sys` (слежение за файлом),
`ours-api`, `ours-codec`, `ours-json`, `saphyr-parser`, `regex` (только с `runtime`: сборка без неё подписки не
загружает), `base64`, `sha2`.

## Устройство

- `src/lib.rs` — `parse(content, supported)`: сервер протокола, которого нет в сборке, и сервер,
  который через него ходит, пропускаются с причиной (`Skipped` без адресов и учётных данных);
  `PROTOCOLS`, `Server`, `Group`.
- `src/links.rs`, `src/url.rs`, `src/base64.rs` — share-ссылки (разбор URL как `net/url` Go).
- `src/xray.rs`, `src/xhttp.rs` — JSON Xray, `xhttpSettings` и `extra`; настройка без аналога
  исключает сервер (клиент должен просить ровно то, что сервер отдаёт).
- `src/clash.rs`, `src/yaml.rs` — `proxies` Clash/mihomo; YAML с якорями и merge-ключами.
- `src/common.rs`, `src/json.rs`, `src/collector.rs` — общее форматам, сборка outbound'ов,
  `Collector` (цепочка без базы не импортируется сломанной).
- `src/config.rs` — секция и раскрытие серверов. Из имён убираются знаки, которые переставляют
  текст (`ours_config::plain_name`); загрузчик убирает их и из ссылок на серверы, а `cache` — из
  сохранённого выбора.
- `src/store.rs` — одно хранилище на процесс: старт, reload, дашборд и `check` видят одни и те же
  серверы.
- `src/runtime.rs` — `prime` (до загрузки — файл или кеш, без сети), `update`, `status` (Admin
  API), `changes` (канал «серверы изменились» для бинарника, который перезагружает конфигурацию по
  её `reload.connections`), `follow` (файл — по изменению, URL — каждые `update`, условные
  запросы по `ETag`/`Last-Modified`).
- `src/saved.rs` — `SavedSubscription`: последняя загрузка в своём формате (`SBCS`) по пути
  `<scope>/subscription/<name>` в каталоге кеша.

## Тесты

`modules/config/subscriptions/tests/formats.rs` — фикстуры реальных провайдеров и ожидаемый
результат рядом (`UPDATE_EXPECTED=1` переписывает); юнит-тесты в большинстве файлов `src/`;
end-to-end — `app/ours/tests/subscriptions.rs`.
