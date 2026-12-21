[English](../../../usage/transports/ws.md) | Русский

# Транспорт `ws` (WebSocket)

WebSocket по RFC 6455: клиент делает `GET` с `Upgrade: websocket`, после ответа `101` поток
протокола идёт бинарными кадрами. Совместим с `ws` sing-box и Xray/V2Ray; проходит через CDN
и обратные прокси с поддержкой WebSocket. Сжатие (permessage-deflate) не согласуется.

## Поля

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `path` | строка | `/` | Путь запроса; `/` добавляется в начало, если его нет |
| `headers` | словарь | — | Дополнительные заголовки клиента; `Host` берётся отсюда |
| `max_early_data` | число | `0` | Сколько первых байт протокола отправить прямо в запросе (0-RTT) |
| `early_data_header_name` | строка | — | Заголовок для ранних данных; без него — в пути |
| `trusted_proxies` | список адресов и префиксов | loopback | Сервер: от каких пиров `X-Forwarded-For` называет клиента, см. [адрес клиента](README.md#адрес-клиента-за-прокси) |

### Клиент

`Host` — значение заголовка `Host` из `headers`, а без него — адрес сервера outbound'а. Чтобы
ходить на IP с доменным `Host` (типично для CDN), задайте `headers.Host`. Без `User-Agent` в
`headers` клиент шлёт `User-Agent` браузера, чей отпечаток задан в [`utls`](../blocks/tls.md#utls),
а без `utls` — `Go-http-client/1.1`, как sing-box.

С `max_early_data` первые байты потока кодируются base64url без паддинга и уходят в путь
запроса или в заголовок `early_data_header_name` (Xray использует
`Sec-WebSocket-Protocol`); остальное — кадрами после `101`.

### Сервер

Принимает только `GET` на свой `path`: при ранних данных в пути — по префиксу, иначе точно.
`Host` не проверяется, `headers` на сервере не используются (как в sing-box).

## Пример

```yaml
inbounds:
  vless-ws:
    vless:
      listen: 127.0.0.1:10000
      users:
        - uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      transport:
        ws:
          path: /ws
          max_early_data: 2048
          early_data_header_name: Sec-WebSocket-Protocol
outbounds:
  cdn:
    vless:
      server: 203.0.113.5:443
      uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      tls:
        sni: cdn.example.com
      transport:
        ws:
          path: /ws
          headers:
            Host: cdn.example.com
          max_early_data: 2048
          early_data_header_name: Sec-WebSocket-Protocol
route:
  final:
    outbound: cdn
```

Сервер здесь слушает без TLS за обратным прокси, который снимает TLS.
