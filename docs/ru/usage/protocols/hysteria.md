[English](../../../usage/protocols/hysteria.md) | Русский

# `hysteria`

Hysteria v1 (протокол версии 3) поверх QUIC: первый поток соединения несёт приветствия, которые
аутентифицируют клиента и фиксируют скорости; дальше — поток QUIC на каждое TCP-соединение или
UDP-сессию, UDP — датаграммы QUIC. Управление перегрузкой — Brutal на согласованной скорости.
Совместим с `hysteria` sing-box. Для новых установок лучше [Hysteria 2](hysteria2.md).

TLS (блок [`tls`](../blocks/tls.md)) обязателен; ALPN по умолчанию — `hysteria`. Общие поля
QUIC — [quic.md](../blocks/quic.md).

Скорость задаётся либо строкой с единицами (`up: "100 Mbps"`; также `Kbps`, `Gbps`, `MBps` —
байты), либо числом мегабит (`up_mbps: 100`). Строка важнее числа.

## Inbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `up`, `up_mbps` | строка / число | обязательно | Скорость отправки сервера |
| `down`, `down_mbps` | строка / число | обязательно | Скорость приёма сервера |
| `users` | список `{name, auth, auth_str}` | — | Пользователи: `auth_str` — пароль строкой, `auth` — байты в base64 |
| `obfs` | `{xplus: {password}}` | — | Обфускация XPlus; вид — ключ, `password` обязателен |

Сокетные настройки — блок [`listener`](../blocks/listen.md). Устаревшие `recv_window_conn`,
`recv_window_client`, `max_conn_client`, `disable_mtu_discovery` действуют, если не заданы
соответствующие поля блока [`quic`](../blocks/quic.md); это настройки hysteria v1, поэтому они в протоколе, а не в общем блоке.

## Outbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `server` | `host:port` | обязательно | Адрес сервера; порт можно не писать при `hop` |
| `hop` | блок | — | Прыжки по портам: `ports` — список `"порт"` или `"начало:конец"`; `interval` — интервал смены порта, по умолчанию `30s`, не меньше `5s` |
| `up`, `up_mbps` | строка / число | обязательно | Скорость отправки клиента |
| `down`, `down_mbps` | строка / число | обязательно | Скорость приёма клиента |
| `auth_str`, `auth` | строка / base64 | — | Пароль пользователя |
| `obfs` | `{xplus: {password}}` | — | Обфускация XPlus; вид — ключ, `password` обязателен |
| `network` | `tcp`, `udp` или список | оба | Что пропускать |

Устаревшие `recv_window_conn`, `recv_window`, `disable_mtu_discovery` — как у inbound.
Блоки: [`tls`](../blocks/tls.md) (обязательно), [`dial`](../blocks/dial.md).

## Пример

```yaml
inbounds:
  hy-in:
    hysteria:
      listen: ":8443"
      up: "200 Mbps"
      down_mbps: 200
      obfs:
        xplus:
          password: obfs-secret
      users:
        - name: alice
          auth_str: secret
      tls:
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem
outbounds:
  hy-out:
    hysteria:
      server: hy.example.com:8443
      up_mbps: 50
      down: "200 Mbps"
      auth_str: secret
      obfs:
        xplus:
          password: obfs-secret
      tls:
        sni: hy.example.com
route:
  final:
    outbound: hy-out
```
