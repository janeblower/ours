[English](../../../usage/blocks/README.md) | Русский

# Общие блоки

Inbound и outbound записываются как объект с **одним блоком протокола** и, рядом с ним,
блоками общего назначения. Вид блока — его ключ; поля `type` и `enabled` не пишутся:
присутствие блока его включает.

```yaml
outbounds:
  proxy:
    vless:                 # блок протокола, ровно один
      server: de.example.com:443
      uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      tls:                   # общий блок
        sni: de.example.com
      transport:             # общий блок, вид — ключ внутри
        ws:
          path: /ws
    dial:                  # только у outbound
      interface: eth0
route:
  final:
    outbound: proxy
```

| Блок | Где | Что задаёт |
|---|---|---|
| [`tls`](tls.md) | inbound, outbound | TLS: сертификаты, SNI, ALPN, uTLS, фрагментация, kTLS |
| [`tls.reality`](reality.md) | inbound, outbound | REALITY поверх TLS 1.3 |
| [`transport`](../transports/README.md) | inbound, outbound | Транспорт V2Ray/Xray: `ws`, `grpc`, `http`, `httpupgrade`, `xhttp` |
| [`dial`](dial.md) | outbound | Как outbound открывает соединение: интерфейс, fwmark, `detour`, таймауты, `tcp`, `udp` |
| [`listener`](listen.md) | inbound | Сокет прослушивания: интерфейс, fwmark, `tcp`, `udp` |
| [`mux`](mux.md) | inbound, outbound (VLESS) | Мультиплексирование sing-mux: `h2mux`, `smux`, `yamux` |
| [`reload`](reload.md) | inbound, outbound, группа | Что перезагрузка конфигурации делает с живыми соединениями |

Общие блоки внутри блока протокола — у всех протоколов, которые их берут, одного вида:

| Блок | Где | Что задаёт |
|---|---|---|
| [`quic`](quic.md) | `hysteria`, `hysteria2`, `tuic` | Окна приёма, keep-alive, idle-таймаут, MTU |
| [`udp_over_tcp`](udp_over_tcp.md) | outbound `socks`, `shadowsocks` | UDP внутри TCP-соединения (UoT) |

Общие блоки одинаковы у всех протоколов и различаются только стороной (inbound, outbound,
правило): `tls` сервера и клиента разный, у trojan и vless на одной стороне — один. То, что есть
только у одного протокола, пишется в его блоке под своим именем.

## Какой протокол какие блоки принимает

Блок, который протокол не принимает, — ошибка загрузки (`outbound `x`: `socks` takes no `tls`
block`).

| Протокол | inbound | outbound |
|---|---|---|
| `anytls` | `tls` | `tls`, `dial` |
| `direct` | — | `dial` |
| `http` | `tls` | `tls`, `dial` |
| `mixed` | `tls` | — |
| `hysteria`, `hysteria2`, `tuic` | `tls` | `tls`, `dial` |
| `shadowsocks` | — | `dial` |
| `shadowtls` | — | `tls`, `dial` |
| `socks` | — | `dial` |
| `tproxy` | — | — |
| `trojan` | `tls`, `transport` | `tls`, `transport`, `dial` |
| `vless` | `tls`, `transport`, `mux` | `tls`, `transport`, `mux`, `dial` |

`reload` принимают все inbound и outbound.

## Где что нельзя писать

- У inbound нет блока `dial`: параметры сокета прослушивания — блок [`listener`](listen.md).
- В блоке протокола outbound нельзя писать поля `dial` (`interface`, `fwmark`, `detour`…), а
  также `tls`, `transport`, `multiplex` — каждое поле живёт в своём блоке, и загрузчик говорит,
  в каком (`` `detour` belongs in the `dial` block ``).
- `outbounds.defaults` — зарезервированное имя: его блоки наследуют все outbound. Подробнее — в
  [dial.md](dial.md#outboundsdefaults).

Описание модулей для разработчиков — `../../architecture/modules/`.
