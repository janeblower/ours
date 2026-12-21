[English](../../../usage/transports/xhttp.md) | Русский

# Транспорт `xhttp`

XHTTP (бывший SplitHTTP) из Xray: поток протокола разбит на обычные HTTP-запросы — скачивание
идёт одним длинным ответом, отправка — одним потоковым запросом или серией `POST`-пакетов.
Проходит через CDN, которые не поддерживают WebSocket и gRPC. Совместим с XHTTP Xray по
HTTP/1.1, HTTP/2 и HTTP/3; в sing-box такого транспорта нет. XHTTP есть у `vless` и
`trojan`; HTTP/3 и `download` — только у `vless`.

## Поля

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `mode` | строка | `auto` | Режим, см. ниже |
| `path` | строка | `/` | Базовый путь; к нему добавляются ID сессии и номер пакета. Допускается `?query` |
| `host` | строка | `tls.sni`, иначе адрес сервера | Имя хоста; сервер с заданным `host` принимает только его |
| `headers` | словарь | — | Дополнительные заголовки; нельзя `Host`, `Content-Length`, `Content-Type`, `Transfer-Encoding`, `Connection` |
| `http_version` | `auto`, `1.1`, `2`, `3` | `auto` | `auto` — как Xray: без TLS HTTP/1.1; с TLS по `tls.alpn`: ровно `h3` — HTTP/3, ровно `http/1.1` — HTTP/1.1, иначе (и под REALITY) HTTP/2. `3` — HTTP/3 поверх QUIC, нужен TLS без REALITY |
| `padding` | число | `100` | Длина паддинга, байт; сервер требует не меньше, до 8192 |
| `padding_obfs` | блок | нет | Паддинг не в `Referer`, а где скажет блок (`xPaddingObfsMode` Xray), см. ниже |
| `uplink` | блок | см. ниже | Как клиент отправляет данные |
| `session`, `seq` | блоки | в пути | Где ID сессии и номер пакета, см. ниже |
| `no_grpc_header` | bool | `false` | Клиент не ставит `Content-Type: application/grpc` на запросы `stream-up`/`stream-one` |
| `no_sse_header` | bool | `false` | Сервер не ставит `Content-Type: text/event-stream` на ответы-потоки |
| `h2` | блок | — | HTTP/2 сервера (`h2Params` Xray): `max_concurrent_streams` (`128`), `stream_window` (2 МиБ), `connection_window` (16 МиБ), `max_frame_size` |
| `download` | блок | нет | Скачивание с другого сервера (`downloadSettings` Xray), см. ниже |
| `posts` | блок | см. ниже | `POST` режима `packet-up`: `max_bytes` — наибольший размер одного (`1000000`), `max_buffered` — сколько сервер буферизует на сессию (`30`), `min_interval` — наименьший интервал между `POST` клиента (`30ms`) |
| `xmux` | блок | см. ниже | Как клиент делит HTTP-соединения между сессиями |
| `trusted_proxies` | список адресов и префиксов | loopback | Сервер: от каких пиров `X-Forwarded-For` называет клиента, см. [адрес клиента](README.md#адрес-клиента-за-прокси) |

Пределы: `posts.max_bytes` ≤ 16 МиБ, `posts.max_buffered` ≤ 1024, их произведение ≤ 64 МиБ,
`padding` ≤ 8192; превышение любого из них — ошибка `XHTTP buffering/header limits exceeded`.
Имена Xray с префиксами (`sc_*`, `x_padding_bytes`, `c_*`, `h_*`) — ошибка с подсказкой.

Сервер держит до 64 МиБ загруженных пакетов на вход, считая только пришедшие байты; когда они
заняты, новые пакеты ждут непрочитанными. Ждать своего запроса на скачивание могут до 1024 сессий
на вход одновременно; сессии со скачиванием числом не ограничены. Один адрес собеседника (для IPv6 —
одна /64) занимает не больше восьмой части того и другого: до 128 ждущих сессий и столько пакетов,
читаемых или ждущих более раннего пакета либо скачивания, сколько вмещает восьмая часть 64 МиБ
(8 при `posts.max_bytes` по умолчанию); остальные его пакеты ждут непрочитанными.
Доля пакетов действует, только пока вход не аутентифицировал клиента (пользователь VLESS или Trojan,
не fallback): после этого пакеты сессии из неё выходят и считаются лишь в 64 МиБ, так что многие
пользователи за одним адресом, например за NAT мобильного оператора, не ждут друг друга.
За пиром из `trusted_proxies` адрес — клиента из `X-Forwarded-For`, так что клиенты одного CDN
получают отдельные доли.

### Режимы

| `mode` | Скачивание | Отправка |
|---|---|---|
| `packet-up` | `GET` с длинным ответом | серия `POST /<путь>/<сессия>/<номер>` |
| `stream-up` | `GET` с длинным ответом | один потоковый `POST /<путь>/<сессия>` |
| `stream-one` | один запрос `POST /<путь>` в обе стороны | |
| `auto` | клиент: `stream-one` под REALITY, иначе `packet-up`; сервер: принимает все режимы | |

Клиент в `auto` выбирает режим как Xray; с `download` под REALITY — `stream-up`. Сервер с
конкретным `mode` принимает только его. Метод отправки задаёт `uplink.method`; сервер, как Xray,
считает отправкой любой запрос не `GET` и `GET` с номером пакета, а `OPTIONS` с
`Access-Control-Request-Method` — предзапросом CORS (отвечает `200`).

### Паддинг, ID сессии, номер пакета, данные

Поля — имена Xray без префиксов; значения — как в Xray.

| Блок.поле | Xray | Значение |
|---|---|---|
| `padding_obfs.placement` | `xPaddingPlacement` | `queryInHeader` (по умолчанию: URL с `?<key>=…` в заголовке `header`), `header`, `cookie`, `query` |
| `padding_obfs.key` | `xPaddingKey` | Имя параметра или cookie (`x_padding`) |
| `padding_obfs.header` | `xPaddingHeader` | Заголовок (`X-Padding`) |
| `padding_obfs.method` | `xPaddingMethod` | `repeat-x` (`X…`) или `tokenish` (base62, длина — по коду Хаффмана HPACK) |
| `uplink.method` | `uplinkHTTPMethod` | Метод отправки (`POST`); `GET` — только в `packet-up` |
| `uplink.data_placement` | `uplinkDataPlacement` | Где данные пакета: `auto`/`body` (тело), `header`, `cookie` — base64url по кускам; последние два — только в `packet-up` |
| `uplink.data_key` | `uplinkDataKey` | Имя заголовков `<key>-<i>` (`X-Data`) или cookie `<key>_<i>` (`x_data`) |
| `uplink.chunk_size` | `uplinkChunkSize` | Размер куска base64 в заголовке или cookie (от 64; по умолчанию 3000–4000 и 2048–3072) |
| `session.placement`, `seq.placement` | `sessionIDPlacement`, `seqPlacement` | `path` (по умолчанию), `query`, `header`, `cookie` |
| `session.key`, `seq.key` | `sessionIDKey`, `seqKey` | Имя параметра, заголовка или cookie (`x_session`/`X-Session`, `x_seq`/`X-Seq`) |
| `session.table`, `session.length` | `sessionIDTable`, `sessionIDLength` | Алфавит ID (или имя Xray: `hex`, `Base62`, …) и длина; без них ID — UUID |

С данными в заголовках сервер должен принимать такие заголовки: `posts.max_bytes` стоит
уменьшить (у Xray предел заголовков по умолчанию — 8 КиБ). Сервер отвечает с заголовками
CORS и паддингом (`X-Padding` или по `padding_obfs`), как Xray.

### `download`

Скачивание сессии идёт к другому серверу — тому же серверу XHTTP, но по другому адресу
(через CDN, напрямую): `server: host:port`, свой `tls` (тот же блок, что у outbound'а; без
него — без TLS) и поля XHTTP для этого запроса (`path`, `host`, `headers`, `http_version`,
`padding`, `xmux`, …). Отправка идёт к серверу outbound'а. Не сочетается с `stream-one`.

### HTTP/3

Клиент открывает QUIC-соединения через dialer outbound'а с его TLS (без uTLS); сервер
(`vless`) с XHTTP по HTTP/3 слушает UDP вместо TCP, TLS ему обязателен.

### `xmux`

| Поле | Значение |
|---|---|
| `max_connections` | Наибольшее число HTTP-соединений; несовместимо с `max_concurrency` (≤ 1024) |
| `max_concurrency` | Сколько сессий на одно соединение (≤ 65535) |
| `max_reuse_times` | Сколько раз соединение можно переиспользовать (`0` — без предела) |
| `max_request_times` | Сколько запросов на одно соединение |
| `max_reusable` | Сколько соединение пригодно для новых сессий, длительность (например, `30m`) |
| `keep_alive_period` | Период keep-alive HTTP/2, длительность (например, `30s`); по умолчанию 45 с, как в Xray |

Если `xmux` не задан совсем: `max_connections: 3`, `max_request_times: 600`,
`max_reusable: 30m`. Если задано хоть одно поле, остальные равны `0` (без предела).

## Пример

```yaml
inbounds:
  vless-xhttp:
    vless:
      listen: ":443"
      users:
        - uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      tls:
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem
      transport:
        xhttp:
          path: /xh
          mode: auto
outbounds:
  xhttp-out:
    vless:
      server: cdn.example.com:443
      uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      tls:
        sni: cdn.example.com
      transport:
        xhttp:
          path: /xh
          mode: stream-up
          xmux:
            max_concurrency: 16
            max_reusable: 600s
          download:
            server: 203.0.113.7:443
            tls:
              sni: cdn.example.com
            path: /xh
route:
  final:
    outbound: xhttp-out
```

С [VLESS Encryption](../protocols/vless.md#vless-encryption) XHTTP работает и вместе с
`flow: xtls-rprx-vision`.
