[English](../../../architecture/libs/http-client.md) | Русский

# ours-http-client

`libs/http-client` — HTTP клиента, который приносит свои соединения: запросы и upgrade по
HTTP/1.1 поверх потока и пул HTTP/2-соединений по серверу с их потоками.

## Граница с `ours-http`

Здесь — только протокол поверх уже открытого `Io` (`AsyncRead + AsyncWrite + Send + Unpin`):
кто дозванивается и как ставится TLS, библиотеке не важно (`Secured` — признак защищённого
соединения). Дозвон через исходящий, TLS из `ours-mod-tls` и опции `http_client` — в
[`ours-http`](../crates/http.md), который зависит от модуля и потому лежит в `crates/`.

## API в общих чертах

- `http1` — один запрос и голова ответа, затем тело по `Content-Length`, chunked или до
  закрытия: `read_head`, `read_body`, `Head`, `Body`, `MAX_HEAD`.
- `h2` — потоки HTTP/2 поверх [`ours-h2`](h2.md) (`common/httpclient` sing-box 1.14.4): туннель
  или тело запроса как байтовый поток (`BodyStream`), `send_body`, `headers`, `parse_uri`, `split`.
- `pool` — `Pool`, `Conn`, `Slot`, `Settings`: одно соединение к серверу за раз со своей
  задачей-драйвером, переиспользуется до `GOAWAY`, обрыва или простоя дольше `idle_timeout`.
  Keep-alive — как x/net `http2.Transport` в настройках sing-box: PING после
  `keep_alive_period` тишины, закрытие, если pong не пришёл за `idle_timeout`. Закрытие
  простаивающего соединения — собственное добавление (x/net так не делает): оно не даёт
  брошенному пулу держать сокет. Пул помнит отказ сервера от extended CONNECT.
- `url::Url` — только `http`/`https`: схема, куда соединяться, путь и query.
- `Error` — различает ошибки по тому, что может сделать вызывающий: откат на HTTP/1.1 законен
  лишь когда сервер не говорит запрошенной версией.

## Кто использует

Только `ours-http`.

## Тесты

Юнит-тесты в `src/` (`http1`, `pool`, `url`); цели фаззинга в `fuzz/` (`response`,
`chunked_roundtrip`).
