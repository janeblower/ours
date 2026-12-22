[English](../../../usage/transports/http.md) | Русский

# Транспорт `http`

HTTP-транспорт V2Ray/sing-box. С TLS — HTTP/2: каждый поток протокола — тело одного
HTTP/2-запроса (V2Ray `h2`); как потоки делят сессии, задаёт `session_mode`. Без TLS — HTTP/1.1-«камуфляж»: запрос
и ответ `200`, затем поток протокола в том же TCP-соединении. Совместим с `http` sing-box. Сервер
разрешает клиенту 250 открытых потоков на HTTP/2-соединение, как HTTP/2-сервер Go.

## Поля

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `host` | строка или список | — | Имена хоста; клиент выбирает одно, сервер принимает только их |
| `path` | строка | `/` | Путь запроса |
| `method` | строка | `PUT` | Метод запроса клиента; сервер с заданным `method` принимает только его, без — любой |
| `headers` | словарь | — | Дополнительные заголовки |
| `idle_timeout` | длительность | `0` (выключено) | Через сколько простоя проверять HTTP/2-сессию пингом |
| `ping_timeout` | длительность | `15s` | Сколько ждать ответа на пинг |
| `session_mode` | строка | `per_shard` | Как в [grpc](grpc.md#поля) |
| `session_per_shard` | bool | `false` | Устарело: принимается с предупреждением в журнале и ни на что не влияет; используйте `session_mode` |
| `share_session` | bool | `false` | Устарело: принимается с предупреждением в журнале и ни на что не влияет; используйте `session_mode` |
| `trusted_proxies` | список адресов и префиксов | loopback | Сервер: от каких пиров `X-Forwarded-For` называет клиента, см. [адрес клиента](README.md#адрес-клиента-за-прокси) |

Сервер принимает и HTTP/1.1, и HTTP/2 (prior knowledge или ALPN `h2`), проверяет путь, а при
заданном `host` — имя хоста. Неподходящий запрос получает отказ с кодом ошибки.

## Пример

```yaml
inbounds:
  vless-h2:
    vless:
      listen: ":443"
      users:
        - uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      tls:
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem
      transport:
        http:
          host: [h2.example.com]
          path: /h2
outbounds:
  h2-out:
    vless:
      server: h2.example.com:443
      uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      tls:
        sni: h2.example.com
      transport:
        http:
          host: h2.example.com
          path: /h2
          idle_timeout: 30s
route:
  final:
    outbound: h2-out
```
