[English](../../../usage/transports/README.md) | Русский

# Транспорты

Транспорт — слой между протоколом и TCP/TLS: протокол (VLESS, Trojan) пишет свой поток не
прямо в TLS, а внутрь WebSocket, gRPC, HTTP/2 или XHTTP. Это позволяет пройти через CDN и
обратные прокси, которые понимают только HTTP.

Транспорт задаётся блоком `transport` внутри блока протокола. Вид транспорта — ключ внутри
блока, поля `type` нет (`transport: {type: ws}` даёт ``unknown transport `type` ``).

```yaml
outbounds:
  proxy:
    trojan:
      server: cdn.example.com:443
      password: secret
      tls:
        sni: cdn.example.com
      transport:
        ws:
          path: /ws
route:
  final:
    outbound: proxy
```

| Транспорт | Файл | Совместимость | Нужен TLS |
|---|---|---|---|
| `ws` | [ws.md](ws.md) | sing-box, Xray, V2Ray | нет |
| `grpc` | [grpc.md](grpc.md) | sing-box, Xray (gun) | нет (без TLS — HTTP/2 без шифрования) |
| `http` | [http.md](http.md) | sing-box (`http`), V2Ray `h2` | нет (без TLS — HTTP/1.1) |
| `httpupgrade` | [httpupgrade.md](httpupgrade.md) | sing-box, Xray | нет |
| `xhttp` | [xhttp.md](xhttp.md) | Xray (SplitHTTP/XHTTP); в sing-box нет | нет |

Транспорт принимают только протоколы [`vless`](../protocols/vless.md) и
[`trojan`](../protocols/trojan.md), у inbound и у outbound. Транспорт `quic` из sing-box не
поддерживается.

## Общее поведение

- TLS задаётся обычным блоком [`tls`](../blocks/tls.md) рядом с `transport`. Если в `tls` нет
  `alpn`, подставляется ALPN транспорта: `h2` для `grpc` и `http`, `http/1.1` для `ws` и
  `httpupgrade`, у `xhttp` — по выбранной версии HTTP.
- С транспортом нельзя VLESS `flow: xtls-rprx-vision` (кроме [VLESS Encryption](../protocols/vless.md#vless-encryption)):
  `flow: Vision over transports is not supported`.
- Мультиплексирование транспорта (HTTP/2-сессии gRPC/HTTP, `xmux` у XHTTP) — внутри
  транспорта; блок [`mux`](../blocks/mux.md) работает поверх него независимо.
- Длительности — строки `15s`, `1m`; заголовки (`headers`) — словарь «имя → строка или список
  строк».

## Адрес клиента за прокси

Серверы `ws`, `httpupgrade`, `http`, `grpc` и `xhttp` сообщают входу адрес клиента: его видят
журнал, правила [`source_ip_cidr`](../config/route/conditions.md) и статистика. Обратный прокси или CDN перед
ours подключается со своего адреса и называет клиента в `X-Forwarded-For`; сервер верит этому
заголовку только от пиров из `trusted_proxies` (адреса и префиксы), а при пустом списке — от
loopback. Список заменяет loopback: если перед ours стоит ещё и локальный прокси, добавьте в него
`127.0.0.1` и `::1`.

Каждый прокси дописывает адрес, от которого получил запрос, поэтому сервер идёт по заголовку справа
мимо доверенных адресов и берёт первый недоверенный; самый левый адрес — то, что прислал клиент, и
он не берётся. Адрес, который не разбирается, останавливает проход на последнем разобранном. Другие
заголовки (`Forwarded`, `X-Real-IP`, `CF-Connecting-IP`) не читаются.

```yaml
inbounds:
  vless-cdn:
    vless:
      listen: 127.0.0.1:10002
      users:
        - uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      transport:
        ws:
          path: /ws
          trusted_proxies:
            - 173.245.48.0/20
            - 2400:cb00::/32
            - 127.0.0.1
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
```
