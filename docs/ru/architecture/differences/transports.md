[English](../../../architecture/differences/transports.md) | Русский

# Транспорты и мультиплексирование

У нас: `modules/transports/{ws,grpc,http,httpupgrade,xhttp}`, общий код — `modules/transports/transport`.
Вид выбирается ключом блока `transport`; неизвестный — ``unknown transport `x`; available: …``.

## V2Ray-транспорты sing-box

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `quic` (V2Ray QUIC transport) | **нет** | вида `transport.quic` нет; расширение `quic` в `modules/transports/transport` — диалер XHTTP поверх HTTP/3, а не V2Ray QUIC transport; в подписках — `unsupported QUIC transport` (`modules/config/subscriptions/src/links.rs`) | редко нужно: в Xray удалён, в подписках редок |
| `grpc` | есть: поверх своего h2, с `grpc-status` в трейлерах и ответами grpc-go на чужие запросы; при приёме — SETTINGS grpc-go (`MAX_FRAME_SIZE` 16384) до чтения чего-либо, на приветствие не HTTP/2 — закрытие; других SETTINGS при открытии нет: окна, как у grpc-go, начинаются с 64 КиБ и растут по оценке BDP (PING, затем `WINDOW_UPDATE` соединения и SETTINGS `INITIAL_WINDOW_SIZE`, до 16 МиБ); предел потоков, как у grpc-go, не объявляется: сверх 250 открытых новый поток отвергается `REFUSED_STREAM`; под TLS (не REALITY) у `trojan` и `vless` соединение, не согласовавшее ALPN, закрывается без единого байта, как у grpc-go; свой предел длины сообщения (16 МиБ); клиент шлёт `User-Agent: grpc-go/1.48.0` | `modules/transports/grpc`, `crates/proto/src/h2/grpc.rs` | — |
| `grpc` клиент: сжатие своих сообщений, `multiMode` | **нет**: принимаем сжатые gzip и `TunMulti`, сами шлём несжатые в `Tun` | `crates/proto/src/h2/grpc.rs` | редко нужно |
| `http` | есть (h2 с TLS, h1 без) | `modules/transports/http` | — |
| `ws` (с early data), `httpupgrade` | есть | `modules/transports/ws`, `httpupgrade` | — |
| Полузакрытие в `ws` | **сверх эталона**: эталон отвечает на кадр закрытия сразу и кончает оба направления. Ours шлёт свой кадр закрытия при закрытии записи, а на кадр собеседника отвечает только при своём, до тех пор продолжая писать: между двумя концами ours каждое направление идёт после конца другого; с эталоном второе направление кончается, как раньше | `modules/transports/ws/src/conn.rs` | — |
| `X-Forwarded-For` на серверах `ws`, `http`, `grpc`, `httpupgrade` и `xhttp` | **иначе**: источником считается только от пира из `trusted_proxies` (при пустом списке — от loopback), и берётся самый правый недоверенный адрес, а не самый левый; sing-box берёт самый левый от любого клиента, и тот сам выбирает адрес, который видят правила `source_ip_cidr` и журнал. `sockopt.trustedXForwardedFor` у Xray — список имён заголовков, при наличии которых он берёт самый левый адрес, кто бы их ни прислал | `crates/transport-api/src/lib.rs` (`forwarded_source`) | — |
| `User-Agent` клиентов `ws` и `httpupgrade` | **иначе**: под `utls` — браузера того же отпечатка и версии (`random`/`randomized` — выбранного), без `utls` — `Go-http-client/1.1`, как у sing-box; sing-box шлёт Go-шный и с отпечатком Chrome. Прочих браузерных заголовков (`Origin`, `Accept-Language`, `Sec-WebSocket-Extensions`) нет, порядок — Go | `libs/tls13/src/presets.rs` (`user_agent`), `Setup::browser` | — |
| `path` у `ws` и `httpupgrade`, `host` у `httpupgrade` | **иначе**: `path` — сам путь с обеих сторон: клиент экранирует каждый байт, которому это нужно, в том числе `%`, как клиент `httpupgrade` Xray; сервер раскодирует путь запроса и сравнивает, как серверы обоих эталонов. Клиент sing-box считает `path` уже экранированным: `/a%20b` он шлёт как есть, ours — как `/a%2520b`. С early data в пути сервер сравнивает экранированный путь (sing-box сравнивает как написан и отказывает пути, которому нужно экранирование). `host` вне видимого ASCII — ошибка конфигурации: клиент Go шлёт IDN в punycode, сервер Go отказывает остальным | `crates/proto/src/http1.rs` (`escape_path`, `path`), `modules/transports/{ws,httpupgrade}` | — |

Поля `ws`, `grpc`, `http`, `httpupgrade` совпадают с `option/v2ray_transport.go` эталона по именам.

| Что | Статус | Где | Оценка |
|---|---|---|---|
| Ответы сервера на чужие запросы (другой путь, хост, метод, не HTTP) | **есть**: как у Go `net/http` эталона: стандартная фраза, `Date`, `Content-Length: 0`, соединение остаётся для следующего запроса (кроме `CONNECT`, как в Go с 1.26.10); `HEAD`, `OPTIONS *`, абсолютная цель и цель-authority, `HTTP/1.x`, `PRI *`, старшие версии (`505`), `CONNECT`, `Expect` (неизвестный — `417`), неизвестный `Transfer-Encoding` (`501`), свёрнутые поля, пробелы в именах, байты вне UTF-8 и строки с одиночным `\n` — как у Go (`requests_are_answered_as_go_answers_them`); на пути `ws` — тексты gobwas/ws | `crates/proto/src/http1.rs` (`serve`, `refuse`) | — |
| То же: тело отказанного запроса | **иначе**: `chunked` и тело от 256 КиБ закрывают соединение (`Connection: close`); Go пропускает и `chunked` короче этого | там же | редко нужно |
| То же: абсолютная цель с хостом, недопустимым в URL (`http://a^b/`, `http://[::1/`) | **иначе**: ответ как на любую другую цель; Go отвечает `400`, у нас так только при порте не из цифр | там же (`request_line`) | редко нужно |
| HTTP/1: запрос с `Transfer-Encoding` рядом с `Content-Length` или по HTTP/1.0 | **иначе**: на запрос с обоими полями XHTTP отвечает `400` и закрывает соединение; Go читает его по `chunked` и соединение оставляет. Прочие отказы на те и другие (`404` на чужом пути, preflight) сохраняют статус Go, но закрывают соединение, как требует RFC 9112 (раздел 6.1). После пакета по HTTP/1.0 XHTTP закрывает соединение всегда | `modules/transports/xhttp/src/server.rs` (`h1_loop`), `crates/proto/src/http1.rs` (`empty_answer`) | — (за фронтендом, который верит длине, остаток тела и запрос другого клиента были бы приняты друг за друга) |
| То же: голова длиннее 64 КиБ | **иначе**: соединение закрывается молча; Go отвечает `431` | там же | редко нужно |
| То же в HTTP/2 | есть: поля как у Go (`content-length`, `date`), HPACK кодируется как у Go (индексация, Huffman) | `modules/transports/http`, `xhttp`, `libs/h2/src/hpack` | — |
| Клиент HTTP/2 (`http`, `grpc`, `xhttp`): начало соединения | есть: как клиент Go `x/net/http2`, как у sing-box и Xray, — SETTINGS `{ENABLE_PUSH 0, INITIAL_WINDOW_SIZE 4 МиБ, MAX_FRAME_SIZE 16384, MAX_HEADER_LIST_SIZE 10 МиБ}` и `WINDOW_UPDATE` соединения на 1 ГиБ, байт в байт | `libs/h2/src/conn.rs` (`Config::go_client`) | — |

## Транспорты Xray

| Что | Статус | Где | Оценка |
|---|---|---|---|
| XHTTP (`splithttp`) | **сверх эталона** (sing-box) | `modules/transports/xhttp` | — |
| XHTTP packet-up: пауза `scMinPostsIntervalMs` по умолчанию | **иначе**: пропускается, когда в очереди уже полный запрос; заданная явно соблюдается всегда | `modules/transports/xhttp/src/client.rs` (`Posts::run`) | — (у Xray выгрузка упирается в 1 МБ на 30 мс, ~270 Мбит/с на соединение) |
| XHTTP `scStreamUpServerSecs`, `serverMaxHeaderBytes`, `trustedXForwardedFor`, `congestionController`, `cwnd`, `h2Params` | **молча** в подписках (серверные или QUIC-параметры) | `modules/config/subscriptions/src/xhttp.rs` (`IGNORED`) | — |
| XHTTP диапазоны (`xPaddingBytes`, `uplinkChunkSize`, `sessionIDLength` и др. как `from-to`) | **иначе**: одно значение; из подписки берётся нижняя граница (у `sessionIDLength` — верхняя) | там же | — |
| XHTTP сервер: паддинг в ответе `stream-up` раз в `scStreamUpServerSecs` | **нет**: ответ без тела до конца отправки | `modules/transports/xhttp/src/server.rs` | редко нужно: клиенты Xray его не ждут |
| XHTTP сервер: сессии и пакеты клиентов, которых он ещё не аутентифицировал | **сверх эталона**: один адрес (для IPv6 — сеть /64; за `trusted_proxies` — адрес клиента) держит не больше 1/8 сессий, ждущих загрузки, и загруженных пакетов, которые хранит вход, а все такие клиенты вместе — не больше половины пакетов; остальное оставлено клиентам, которых вход аутентифицировал. Xray не ограничивает ни то, ни другое. Цена: четыре адреса, чьи сессии ждут невостребованными (до 30 с каждая), заполняют эту половину, и пока они не истекут, новая packet-up сессия любого клиента получает `408` — её первому пакету нет места; клиенты за одним адресом CGNAT делят одну 1/8 | `modules/transports/xhttp/src/server.rs` (`SHARES`, `UNKNOWN`) | — (клиент, знающий путь, но не ключ, не должен занимать память тех, кто знает и то и другое) |
| XHTTP HTTP/3 и `download` у `trojan` | **нет**: только у `vless` | `modules/protocols/vless/src/connector.rs` | редко нужно: по запросу |
| RAW/TCP с `header.type: http` | **частично**: без TLS читается, поверх TLS — `unsupported TCP header over TLS: http` | `modules/config/subscriptions/src/links.rs`, `xray.rs` | редко нужно |
| mKCP | **нет** | — | редко нужно: в подписках редок |
| `domainsocket`, `quic` | **нет** | — | мусор: удалены в Xray |
| XDRIVE (туннель через Google Drive или шаблонный HTTP-бэкенд) | **нет** | — | редко нужно: появился в v26.9.30 |
| `masque` (CONNECT-IP как транспорт) | **нет** | — | редко нужно, вместе с endpoint'ами MASQUE (см. [protocols.md](protocols.md)) |
| `finalmask` (`sudoku`, `header-*`, `mkcp-*`, `salamander` вне Hysteria 2, `xdns`, `xicmp`, `xmc`, `udpHop`, `realm`) | **нет**; `fragment`, `noise` — **молча** | `modules/config/subscriptions/src/common.rs` (`masks`) | `fragment` — сделать через TLS-фрагментацию; остальное — редко нужно |

## Мультиплексирование (`mux`)

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `smux`, `yamux`, `h2mux` | есть | `modules/protocols/mux` | — |
| Полузакрытие в `smux` и `anytls` | **сверх эталона**: в протоколах его нет, эталон считает FIN концом обоих направлений. Ours шлёт FIN при закрытии записи и читает дальше, а после FIN собеседника продолжает писать: между двумя концами ours каждое направление идёт после конца другого; с эталоном второе направление кончается, как раньше. В `anytls` концы сообщают об этом в настройках (`half-close=1`, ключ, который эталон пропускает), и с собеседником, который этого не сказал, FIN кончает оба направления, как у эталона; сервер версии 1, который настроек не шлёт вовсе, считается таким через 3 с после настроек клиента | `modules/protocols/mux/src/smux.rs`, `modules/protocols/anytls/src/session.rs` | — |
| `mux` у vmess | **нет** | см. [protocols.md](protocols.md) | не доделано: вместе с vmess |
