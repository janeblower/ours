[English](../../../usage/protocols/tuic.md) | Русский

# `tuic`

TUIC v5 поверх QUIC: клиент аутентифицируется ключом, выведенным из своей TLS-сессии
(UUID и пароль), дальше — поток QUIC на каждое TCP-соединение, а UDP — датаграммы QUIC или
поток на пакет. Совместим с `tuic` sing-box и официальным TUIC v5.

TLS (блок [`tls`](../blocks/tls.md)) обязателен с обеих сторон; ALPN обе стороны должны
задать одинаковый (обычно `h3`). Общие поля QUIC — [quic.md](../blocks/quic.md).

## Inbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `users` | список `{name, uuid, password, enabled}` | — | Пользователи; `uuid` обязателен; без пользователей не пускает никого |
| `users[].enabled` | bool | `true` | `false` — запись остаётся, имя и UUID заняты, но по ней никого не пускает |
| `congestion_control` | `cubic`, `new_reno`, `bbr` | `cubic` | Управление перегрузкой |
| `auth_timeout` | длительность | `3s` | Сколько ждать аутентификации клиента |
| `zero_rtt_handshake` | bool | `false` | Принимать 0-RTT (быстрее, но уязвимо к повтору) |
| `heartbeat` | длительность | `10s` | Интервал heartbeat |

Сокетные настройки — блок [`listener`](../blocks/listen.md) (сервер слушает UDP).

## Outbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `server` | `host:port` | обязательно | Адрес сервера |
| `uuid` | строка | обязательно | UUID пользователя |
| `password` | строка | — | Пароль |
| `congestion_control` | `cubic`, `new_reno`, `bbr` | `cubic` | Управление перегрузкой |
| `relay` | `native`, `quic`, `stream` | `native` | Как идёт UDP: `native` — датаграммы QUIC, `quic` — поток на пакет (надёжно, без потерь), `stream` — UDP-over-TCP поверх потока TUIC. `udp_relay_mode`, `udp_over_stream` sing-box — ошибка с подсказкой |
| `zero_rtt_handshake` | bool | `false` | 0-RTT рукопожатие |
| `heartbeat` | длительность | `10s` | Интервал heartbeat |
| `network` | `tcp`, `udp` или список | оба | Что пропускать |

Блоки: [`tls`](../blocks/tls.md) (обязательно), [`dial`](../blocks/dial.md).

## Пример

```yaml
inbounds:
  tuic-in:
    tuic:
      listen: ":8443"
      congestion_control: bbr
      users:
        - name: alice
          uuid: b831381d-6324-4d53-ad4f-8cda48b30811
          password: secret
      tls:
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem
        alpn: [h3]
outbounds:
  tuic-out:
    tuic:
      server: tuic.example.com:8443
      uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      password: secret
      congestion_control: bbr
      tls:
        sni: tuic.example.com
        alpn: [h3]
      relay: native
route:
  final:
    outbound: tuic-out
```
