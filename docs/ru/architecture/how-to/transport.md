[English](../../../architecture/how-to/transport.md) | Русский

# Добавить транспорт

Транспорт — слой под протоколом (VLESS, Trojan…): превращает одно соединение в байтовый поток
протокола, пряча кадры WebSocket, HTTP upgrade, HTTP-запрос или gRPC. Образец —
`modules/transports/ws`; общий интерфейс — контракт `ours-transport-api` (`crates/transport-api`); точка
принадлежит модулю `transport` (`modules/transports/transport`).

## Как устроена точка

- Модуль `transport` открывает точку: `Provide::Point("transport")`
  (`crates/transport-api/src/variant.rs`). Он же определяет интерфейс:
  `ClientTransport::connect`, `ServerTransport::accept`, `Setup` (что известно при сборке),
  `Request` (что известно о соединении), `Caps` (что транспорт несёт; сейчас `Caps::STREAM`).
- Модуль транспорта добавляет **вариант блока** `transport` — `Provide::Block { block:
  "transport", key: "<имя>", decode }`. Ядро (`Modules::new`) требует, чтобы точку открывал
  модуль из `requires`, поэтому `requires: &["transport"]`.
- Протокол не знает транспортов по имени: объявляет блок в `Provide::Blocks { …, blocks:
  &["tls", "transport", …] }` и при сборке берёт `ours_transport_api::client(blocks, &setup,
  Caps::STREAM)` / `server(...)`. Если транспорт не даёт нужного `Caps`, сборка падает с
  ``transport `<имя>` does not carry what this protocol needs``.

Протокол открывает поток через `connect_client`. Транспорт сначала пробует переиспользовать
сессию. Если сессии нет, он выбирает переданный TCP-поток или дозвон через `Setup::connector`.
Протокол задаёт настройки TLS и передаёт свой dialer, включая detour и привязку интерфейса.
На сервере `Incoming::serve` распределяет логические потоки по шардам. Для HTTP/3
`QuicListener` варианта `quic` точки (`ours_transport_api::Quic`, его добавляет модуль
транспорта с feature `quic`) принимает QUIC, а транспорт получает `QuicSession`. Протокол берёт
вариант из `Extensions`; без него транспорт поверх QUIC отклоняется.

Транспорт владеет переданным соединением и закрывает его и запущенные им задачи при ошибке.
Датаграммы протокола обрабатывает сам протокол или mux.

## Шаги

1. Крейт `modules/transports/<имя>`, пакет `ours-mod-transport-<имя>`, зависимости `ours-api`,
   `ours-codec`, `ours-transport-api` (+ `ours-bufpool`, `ours-h2` и т.д. по нужде) — по
   [module.md](module.md).
2. Опции блока — `#[derive(ours_codec::Options)]`, как `Config` в
   `modules/transports/ws/src/options.rs`; проверки значений, которые иначе всплыли бы ошибкой на
   проводе, — при построении (`Options::new`).
3. Реализовать `ClientTransport` и `ServerTransport` (`kind`, `alpn`, `connect`/`accept`).
   Рукопожатие ограничено `Setup::handshake_timeout` (`HANDSHAKE_TIMEOUT` по умолчанию).
4. Описание вида и модуль:

   ```rust
   const KIND: ours_transport_api::Kind<Config> = ours_transport_api::Kind {
       name: "ws",
       gives: ours_transport_api::Caps::STREAM,
       client: |o, s| Ok(std::sync::Arc::new(options::client(o, s)?)),
       server: |o, s| Ok(std::sync::Arc::new(options::server(o, s)?)),
   };

   pub const MODULE: ours_api::Module = ours_api::Module {
       name: "transport-ws",
       requires: &["transport"],
       provides: &[
           ours_api::Provide::Block { block: "transport", key: "ws",
               decode: |node| ours_transport_api::variant::decode(node, &KIND) },
           ours_api::Provide::Schema { name: "transport.ws", schema: |_|
               ours_config::schema::block(ours_config::schema::fields_of::<V2RayWebsocketOptions>(&[])) },
       ],
   };
   ```

   `variant::decode` декодирует опции и сохраняет в блоке `Configured` — замыкания сборки
   клиента и сервера.
5. Бинарник: feature `transport-<имя> = ["dep:ours-mod-transport-<имя>"]`, строка в `LIST` под `#[cfg(feature =
   "transport-<имя>")]`.
6. JSON Schema вида — часть `Provide::Schema { name: "transport.<имя>" }` модуля (пример
   выше): загрузчик собирает блок `transport` схемы из таких частей модулей сборки.
7. Подписки, если формат описывает этот транспорт: `modules/config/subscriptions/src/json.rs`
   (`Transport`) и читатели форматов.

## Тесты

- `modules/transports/<имя>/tests/` — клиент против сервера на loopback; образец —
  `modules/transports/ws/tests/ws.rs`, регрессии — `modules/transports/ws/tests/regressions.rs`.
- В связке с протоколом — тесты `trojan`/`vless` и `tests/interop/vless_singbox.py`
  (транспорты, TLS, REALITY).
- E2E: сценарии вида `trojan-ws`, `httpupgrade-tls` в `tests/e2e/scenarios/` — см.
  [E2E](../testing/e2e.md).
