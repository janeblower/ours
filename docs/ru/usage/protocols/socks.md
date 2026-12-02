[English](../../../usage/protocols/socks.md) | Русский

# `socks`

SOCKS4, SOCKS4a и SOCKS5. Совместим с `socks` sing-box.

## Inbound

Один TCP-порт для всех трёх версий: `CONNECT`, а у SOCKS5 — `UDP ASSOCIATE` (UDP-пакеты через
отдельный UDP-сокет). Понимает UDP-over-TCP sing-box (соединение на `sp.v2.udp-over-tcp.arpa` или v1
`sp.udp-over-tcp.arpa`; см. [udp_over_tcp](../blocks/udp_over_tcp.md)).

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `users` | список `{username, password}` | — | Логин и пароль SOCKS5; без списка вход открыт |

Сокетные настройки — блок [`listener`](../blocks/listen.md); `udp.timeout` в нём действует на UDP-сессии.
Блоков `tls` и `transport` нет. Поле `domain_resolver` не поддерживается — запуск завершается
ошибкой `domain_resolver: not implemented yet`.

## Outbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `server` | `host:port` | обязательно | Адрес SOCKS-сервера |
| `version` | `4`, `"4a"`, `5` (число или строка) | `5` | Версия протокола |
| `username`, `password` | строка | — | Аутентификация (SOCKS4 — только `username`) |
| `network` | `tcp`, `udp` или список | оба | Что пропускать через этот outbound |
| `udp_over_tcp` | блок | — | UDP внутри TCP: [udp_over_tcp](../blocks/udp_over_tcp.md) |

UDP идёт через `UDP ASSOCIATE` SOCKS5 или, с `udp_over_tcp`, внутри TCP-соединения. У SOCKS4
своего UDP нет, но с `udp_over_tcp` UDP через него работает.

Блок: [`dial`](../blocks/dial.md). Блока `tls` нет.

## Пример

```yaml
inbounds:
  socks-in:
    socks:
      listen: 0.0.0.0:1080
      users:
        - username: user
          password: pass
outbounds:
  upstream:
    socks:
      server: 192.0.2.10:1080
      version: "5"
      username: corp
      password: secret
      udp_over_tcp: {}
route:
  final:
    outbound: upstream
```

Минимальный outbound:

```yaml
outbounds:
  upstream:
    socks:
      server: 127.0.0.1:1080
route:
  final:
    outbound: upstream
```

Описание модуля для разработчиков — [modules/socks](../../architecture/modules/socks.md).
