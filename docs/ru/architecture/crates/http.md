[English](../../../architecture/crates/http.md) | Русский

# ours-http

`crates/http` — HTTP-клиент для того, что ours скачивает и говорит сам: удалённые
rule-sets и DNS over HTTPS (`GET`, прочитанный целиком), пробы групп, подписки, и туннели `ws`,
`httpupgrade` и `grpc-lite` (`CONNECT` или upgrade HTTP/1.1 до сырого потока).

## Устройство

- Основа — HTTP/1.1: у каждого запроса своё соединение, закрываемое после ответа.
- HTTP/2 держит одно соединение к серверу в пуле и несёт по нему все запросы и туннели
  ([`ours-http-client`](../libs/http-client.md) поверх [`ours-h2`](../libs/h2.md)); `h2.rs` —
  запрос с потоковым телом, `CONNECT` и extended `CONNECT`.
- Версия берётся из опций `http_client`/`http_clients` (`options.rs`, `option/http.go`
  sing-box 1.14.4) и никогда молча не понижается: явно выбранная версия падает там, где её
  нельзя говорить; `auto` откатывается на HTTP/1.1.
- `Client::new` (загрузчик по HTTP/1.1 с заголовками), `with_dialer` (свой диалер и
  сертификаты), `with_outbound` (через исходящий — для rule-set, DNS-сервера или пробы).
  Трейт `Dialer`, `OutboundDialer`; `RequestHead`, `ResponseStream`, `FullResponse`.
- `Options` — версия, пул (`pool_settings`, `idle_timeout`, `keep_alive_period`, окна,
  `max_concurrent_streams`), заголовки, `max_body_size` (`MAX_BODY_SIZE`).

## Почему в `crates/`, а не в `libs/`

TLS-клиенты строит фабрика, которую передаёт вызывающий (`ours_tls_options::Tls`, её публикует
модуль `tls`), дозвон — через исходящие `ours-api`. Протокольная
часть без них вынесена в `libs/http-client`.

## Features

Нет: TLS строит переданная фабрика, поэтому бинарник без реализации модуля `tls` говорит
только голый HTTP (`crates/http/tests/plaintext.rs`).

## Кто использует

Необязательная зависимость бинарника (фича `subscriptions`) и модулей `subscriptions`
(`runtime`), `dns` (DoH), `router` (remote rule-sets), `group` (`probe`), `adblock` (загрузка списков), `hysteria2`
(masquerade).

## Тесты

`crates/http/tests/`: `client.rs` (через `direct` к локальному серверу, HTTP и TLS, данные в
`crates/http/tests/data/`), `h2.rs` (против сервера крейта `h2`, выбор версии по ALPN, upgrade `101`),
`plaintext.rs` (без TLS), `stall.rs` (загрузка с сервера, переставшего слать данные, падает, а не
ждёт вечно), `network.rs` — 4 теста в интернет, `#[ignore]`, запуск
`--ignored`.
