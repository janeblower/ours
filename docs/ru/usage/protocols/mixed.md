[English](../../../usage/protocols/mixed.md) | Русский

# `mixed` (только inbound)

HTTP-прокси и SOCKS4/4a/5 на одном порту. Протокол определяется по первому байту: `4` и `5` —
SOCKS, остальное — HTTP; ошибки угадывания нет, потому что HTTP-метод не может начинаться с
этих байтов. Совместим с `mixed` sing-box.

Возможности — как у [`http`](http.md) inbound (CONNECT, forward-запросы, Basic) и
[`socks`](socks.md) inbound (CONNECT, UDP ASSOCIATE у SOCKS5, UDP-over-TCP). Один список
`users` действует для обоих протоколов; при перезагрузке смена `users` применяется без
пересборки входа.

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `users` | список `{username, password}` | — | Учётные записи; без списка вход открыт. Имя не повторяется: HTTP берёт один пароль на имя |

Сокетные настройки — блок [`listener`](../blocks/listen.md); `udp.timeout` действует на UDP ASSOCIATE.
Принимает блок [`tls`](../blocks/tls.md); SOCKS поверх TLS не поддерживается — такое соединение
закрывается с ошибкой `SOCKS over TLS on a mixed inbound is not supported`.

Не поддерживается: `set_system_proxy`, `domain_resolver` (`not implemented yet`).

## Пример

```yaml
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080
      users:
        - username: user
          password: pass
    listener:
      udp:
        timeout: 2m
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
```

Минимальный:

```yaml
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
```
