[English](../../../usage/blocks/udp_over_tcp.md) | Русский

# `udp_over_tcp`

UDP-over-TCP (UoT) sing-box: UDP-пакеты идут внутри TCP-соединения с сервером, через
специальный адрес назначения `sp.v2.udp-over-tcp.arpa`. Нужен, когда сервер или путь до него не
пропускает UDP. Сервер должен понимать UoT (sing-box, ours).

Поле пишется в блоке протокола outbound. Работает у [`socks`](../protocols/socks.md) и
[`shadowsocks`](../protocols/shadowsocks.md). У `shadowsocks` с UoT блок `mux` не действует, как
в sing-box.

Присутствие поля включает UoT: `udp_over_tcp: {}` — версия 2; `enabled` не пишется. Можно
также `udp_over_tcp: true`.

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `version` | `1` или `2` | `2` | Версия протокола UoT; версии выше 2 — ошибка |

Входящую сторону UoT понимают inbound'ы [`socks`](../protocols/socks.md),
[`mixed`](../protocols/mixed.md) и [`shadowsocks`](../protocols/shadowsocks.md): соединение на
`sp.v2.udp-over-tcp.arpa` (или `sp.udp-over-tcp.arpa` для версии 1) превращается в UDP-сессию.

## Пример

```yaml
outbounds:
  socks-uot:
    socks:
      server: 192.0.2.10:1080
      udp_over_tcp:
        version: 2
route:
  final:
    outbound: socks-uot
```
