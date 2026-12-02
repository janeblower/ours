[English](../../../usage/blocks/mux.md) | Русский

# Блок `mux`

Мультиплексирование sing-mux: много соединений внутри одного соединения с сервером.
Совместимо с `multiplex` sing-box. Принимают [VLESS](../protocols/vless.md),
[Trojan](../protocols/trojan.md) и [Shadowsocks](../protocols/shadowsocks.md) — у inbound и у
outbound. У других протоколов блока нет.

Xray-мультиплексирование mux.cool (и XUDP) — другое: VLESS-inbound принимает его всегда, без
блока `mux`; VLESS-outbound включает его ключом `xray` (см. ниже и
[vless.md](../protocols/vless.md#udp-xudp-и-mux)).

## Outbound

Протокол — ключ блока: `h2mux`, `smux` или `yamux`.

```yaml
mux:
  smux:
    max_connections: 4
    min_streams: 4
```

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `max_connections` | число | `0` (без предела) | Сколько соединений с сервером держать одновременно |
| `min_streams` | число | `0` | Сколько потоков посадить в соединение, прежде чем открыть следующее; действует только вместе с `max_connections` |
| `max_streams` | число | `0` | Сколько потоков максимум в одном соединении (работает, если `max_connections` не задан) |
| `padding` | bool | `false` | Дополнять трафик паддингом sing-mux; сервер должен требовать его же |
| `brutal` | `{up_mbps, down_mbps}` | — | TCP Brutal, см. ниже |

Без пределов каждый новый поток может открыть новое соединение. Пустое соединение
закрывается через 30 секунд простоя.

### mux.cool Xray (`xray`)

Только у VLESS: клиент mux.cool, как `mux` outbound'а Xray. Сервер — Xray или VLESS-inbound ours.

```yaml
mux:
  xray:
    concurrency: 8
```

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `concurrency` | число | `8` | Сколько TCP-соединений держать в одном соединении с сервером; отрицательное — TCP идёт без mux.cool |
| `xudp_concurrency` | число | `16` | То же для UDP; отрицательное — UDP идёт как без блока (XUDP по соединению на поток) |
| `xudp_proxy_udp_443` | `reject`, `allow`, `skip` | `reject` | UDP на порт 443 (QUIC): отвергнуть, чтобы клиент перешёл на TCP, пустить через mux.cool или отправить без него |

Одно соединение несёт не больше 128 сессий за жизнь; пустое закрывается через 16 секунд.
UDP-пакет больше 8 КиБ отбрасывается: Xray на таком рвёт всё соединение. С флоу Vision
блок — ошибка: сервер Xray разрывает mux.cool с TCP под Vision.

## TCP Brutal

`brutal: {up_mbps, down_mbps}` — у outbound и у inbound, как `brutal` sing-box: присутствие
блока его включает, `enabled` не пишется. Скорости — целые Мбит/с, не меньше 1.

После открытия сессии клиент сообщает серверу свою скорость приёма, сервер отвечает своей, и
каждая сторона ставит на свой TCP-сокет алгоритм `brutal` со скоростью отправки, равной
меньшему из своего `up_mbps` и скорости приёма другой стороны. Клиент с Brutal держит одно
соединение с сервером.

Нужен модуль ядра [tcp-brutal](https://github.com/apernet/tcp-brutal) на сервере (и на клиенте,
чтобы ускорить отправку с него). Без модуля сервер отвечает ошибкой, и сессия не открывается:
``brutal exchange: remote error: enable TCP Brutal: … please make sure you have installed the
tcp-brutal kernel module``. Сервер без `brutal` отвечает `brutal is not enabled by the server`.
Клиент, которому не удалось включить Brutal у себя, работает дальше без него. Сервер ставит
Brutal только на соединение без [транспорта](../transports/README.md) и не под TLS 1.2; на
остальных отвечает ошибкой.

## Inbound

Inbound понимает любой из трёх протоколов, ключ протокола не пишется.

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `padding` | bool | `false` | Требовать паддинг от клиентов |
| `brutal` | `{up_mbps, down_mbps}` | — | TCP Brutal для клиентов, которые его просят |

Без блока `mux` inbound отвергает sing-mux-соединения (`multiplex is disabled`).

## Пример

```yaml
inbounds:
  vless-in:
    vless:
      listen: ":443"
      users:
        - uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      tls:
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem
      mux:
        padding: true
outbounds:
  vless-out:
    vless:
      server: de.example.com:443
      uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      tls:
        sni: de.example.com
      mux:
        h2mux:
          max_connections: 4
          padding: true
route:
  final:
    outbound: vless-out
```

Для разработчиков: [модуль `mux`](../../architecture/modules/mux.md).
