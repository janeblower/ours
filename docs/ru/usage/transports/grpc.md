[English](../../../usage/transports/grpc.md) | Русский

# Транспорт `grpc`

gRPC «lite»: каждый поток протокола — HTTP/2-запрос `POST /<service_name>/Tun` с
`content-type: application/grpc`, данные — protobuf-сообщения с байтами. Совместим с `grpc`
sing-box и gRPC (gun) Xray/V2Ray. Проходит через CDN с поддержкой gRPC.

Для всех, кроме клиентов, сервер выглядит как сервер grpc-go: те же коды ответа и трейлеры.
Сервер принимает и `/<service_name>/TunMulti` (`multiMode` из Xray), и сообщения, сжатые gzip;
клиент шлёт `Tun` и сам не сжимает.

Потоки outbound'а идут в HTTP/2-сессиях с сервером, как их раскладывает `session_mode`. Нужен
HTTP/2: с TLS — по ALPN `h2`, без TLS — HTTP/2 без шифрования (prior knowledge); HTTP/1.1-запрос
сервер отвергает. Сервер разрешает клиенту 250 открытых потоков на соединение, как сервер gRPC lite
sing-box (HTTP/2-сервер Go), но, как grpc-go, предел не объявляет: поток сверх него отвергается.

## Поля

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `service_name` | строка | `""` | Имя сервиса; путь запроса — `/<service_name>/Tun` |
| `idle_timeout` | длительность | `0` (выключено) | Через сколько простоя без потоков проверять сессию пингом |
| `ping_timeout` | длительность | `15s` | Сколько ждать ответа на пинг, прежде чем закрыть сессию |
| `permit_without_stream` | bool | `false` | Слать пинги и при отсутствии потоков |
| `session_mode` | строка | `per_shard` | Как клиент раскладывает потоки по HTTP/2-сессиям (расширение ours, см. ниже) |
| `session_per_shard` | bool | `false` | Устарело: то же, что `session_mode: per_shard` |
| `share_session` | bool | `false` | Устарело: то же, что `session_mode: shared` |
| `trusted_proxies` | список адресов и префиксов | loopback | Сервер: от каких пиров `X-Forwarded-For` называет клиента, см. [адрес клиента](README.md#адрес-клиента-за-прокси) |

Значения `session_mode`:

- `per_shard` — своя сессия на каждый поток исполнения (шард) клиента, открывается при первом
  потоке шарда; все потоки шарда идут в ней. Сама сессия может работать на другом шарде. Закрытую
  или получившую GOAWAY сессию шард заменяет новой. Соединений столько, сколько шардов в деле.
- `shared` — одна сессия на outbound для всех потоков, как в sing-box и Xray: меньше всего
  рукопожатий и соединений через CDN, но всё упирается в одно ядро.
- `per_stream` — поток не делит занятую сессию: если свободной нет, открывается ещё одна, и она
  закрывается GOAWAY вместе со своим последним потоком; первая остаётся и без потоков. Итог —
  соединение на каждый одновременный поток.

Каждая сессия работает на одном ядре; см.
[`runtime.stream_placement`](../config/runtime.md#потоки-http2-сессий).

Устаревшие флаги принимаются с предупреждением в журнале; `session_per_shard` вместе с
`share_session` или флаг, противоречащий `session_mode`, — ошибка конфигурации.

## Пример

```yaml
inbounds:
  trojan-grpc:
    trojan:
      listen: ":443"
      users:
        - password: secret
      tls:
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem
      transport:
        grpc:
          service_name: TunService
outbounds:
  grpc-out:
    trojan:
      server: grpc.example.com:443
      password: secret
      tls:
        sni: grpc.example.com
      transport:
        grpc:
          service_name: TunService
          idle_timeout: 60s
          ping_timeout: 20s
route:
  final:
    outbound: grpc-out
```
