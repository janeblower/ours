[English](../../../usage/transports/httpupgrade.md) | Русский

# Транспорт `httpupgrade`

HTTP/1.1 Upgrade без WebSocket-кадров: клиент делает `GET` с `Upgrade: websocket`, сервер
отвечает `101 Switching Protocols`, после чего поток протокола идёт по соединению как есть.
Дешевле WebSocket (нет кадрирования), проходит через CDN и прокси, понимающие Upgrade.
Совместим с `httpupgrade` sing-box и Xray.

## Поля

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `host` | строка | `tls.sni`, иначе адрес сервера | `Host` запроса; сервер с заданным `host` принимает только его (иначе `400`) |
| `path` | строка | `/` | Путь; сервер отвечает `404` на другой путь или метод |
| `headers` | словарь | — | Дополнительные заголовки клиента; без `User-Agent` шлётся браузерный под [`utls`](../blocks/tls.md#utls), иначе `Go-http-client/1.1`, как у sing-box |
| `trusted_proxies` | список адресов и префиксов | loopback | Сервер: от каких пиров `X-Forwarded-For` называет клиента, см. [адрес клиента](README.md#адрес-клиента-за-прокси) |

Сервер, как и у `ws`, после `101` отдаёт поток без кадров; при `Sec-WebSocket-Key` от клиента
отвечает корректным `Sec-WebSocket-Accept`.

## Пример

```yaml
inbounds:
  vless-hu:
    vless:
      listen: 127.0.0.1:10001
      users:
        - uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      transport:
        httpupgrade:
          path: /up
outbounds:
  hu-out:
    vless:
      server: cdn.example.com:443
      uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      tls:
        sni: cdn.example.com
      transport:
        httpupgrade:
          host: cdn.example.com
          path: /up
route:
  final:
    outbound: hu-out
```
