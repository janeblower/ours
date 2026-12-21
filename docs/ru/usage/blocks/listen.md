[English](../../../usage/blocks/listen.md) | Русский

# Блок `listener`

Сокетные настройки inbound — блок `listener` рядом с блоком протокола, как [`dial`](dial.md) у
outbound. Адрес `listen: host:port` остаётся в блоке протокола, как `server` у outbound. Блок
одинаков у всех inbound (`anytls`, `direct`, `http`, `mixed`, `hysteria`, `hysteria2`,
`redirect`, `shadowsocks`, `shadowtls`, `socks`, `tproxy`, `trojan`, `tuic`, `vless`); у `tun`
действует только `udp.timeout`.

```yaml
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080      # адрес — в протоколе
      users:                      # поле протокола
        - username: user
          password: pass
    listener:                     # сокет — рядом
      tcp:
        fast_open: true
      udp:
        timeout: 2m
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
```

## Адрес

`listen: host:port` в блоке протокола: `:1080` — все адреса, `[::1]:1080` — IPv6. Порт пишется
только здесь: отдельное поле `listen_port` — ошибка (`` `listen_port` belongs in `listen: host:port` ``).
`listen` обязателен, порт в нём тоже: вход без `listen` — ``inbound: `listen` is required``,
адрес без порта — ``listen: `127.0.0.1` has no port``. Свободный порт на выбор системы задаётся
явно, нулём: `listen: 127.0.0.1:0` (все шарды слушают один и тот же выбранный порт).

Два входа на одном адресе и порту — ошибка загрузки (``inbound `b` listens on port 1080 (tcp)
as inbound `a` does``): TCP-входы сталкиваются с TCP, UDP — с UDP, так что TCP-вход и QUIC-вход
на одном порту допустимы. Порт, который уже держит другой процесс, в том числе второй экземпляр
ours, — ошибка запуска: ``listen 127.0.0.1:1080 (tcp): address already in use by another process or inbound``.

## Поля `listener`

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `interface` | строка | — | Привязать сокет к интерфейсу |
| `fwmark` | число | — | Метка `SO_MARK` сокета |
| `reuse_addr` | bool | `false` | `SO_REUSEADDR` |
| `netns` | имя или путь | — | Сетевое пространство имён, в котором слушает вход: имя из [`network_namespaces`](../config/network-namespaces.md), путь (`/run/netns/vpn`, `/proc/<pid>/ns/net`) или имя `ip netns`. Принятые соединения и ответы UDP остаются в нём, выходы соединяются из пространства самого процесса. Нужен `CAP_SYS_ADMIN`; пространство, в которое войти нельзя, — ошибка загрузки |
| `tcp` | блок | — | `fast_open` (TCP Fast Open), `multi_path` (MPTCP), `congestion` — алгоритм управления перегрузкой принятых соединений ([как в `dial`](dial.md#tcpcongestion)), `keep_alive` — `false` выключает, блок `{idle, interval}` задаёт простой до первой пробы и интервал проб. Тот же блок, что в [`dial`](dial.md) |
| `udp` | блок | — | `timeout` — сколько живёт UDP-сессия без пакетов (по умолчанию `5m`, число без единиц — секунды); `fragment` — разрешить фрагментацию UDP (QUIC-входы, `tproxy`, `direct`) |
| `first_request` | блок | — | `timeout` — сколько принятое соединение может идти до своего первого запроса (по умолчанию `60s`); `limit` — сколько соединений входа может одновременно ждать первого запроса (по умолчанию без предела). См. [ниже](#first_request) |

Сокетные поля в блоке протокола — ошибка с подсказкой:
``` `interface` belongs in the inbound's `listener` block ```. Неизвестное поле в `listener` —
``listener: unknown field `x` ``.

`tcp` у QUIC-входов (`hysteria`, `hysteria2`, `tuic`) не действует: они слушают UDP. Их
QUIC-настройки — общий блок [`quic`](quic.md) в протоколе.

`udp.timeout` действует у входов, которые принимают UDP: `socks`, `mixed`, `direct`, `tproxy`, `tun`,
`shadowsocks`, `trojan`, `vless`, QUIC-входов.

## `first_request`

Принятое соединение должно прислать первый запрос протокола за `timeout`, считая от приёма: TLS
(или REALITY) и транспорт, если они есть, плюс заголовок протокола — запрос SOCKS, голову HTTP,
заголовок Shadowsocks, VLESS или Trojan, ClientHello у ShadowTLS v2/v3, пароль AnyTLS. Не успело —
соединение молча закрывается. После первого запроса предела нет: простои туннеля, запросы
keep-alive, UDP ASSOCIATE и потоки mux это не затрагивает. У каждого потока транспорта (WebSocket,
HTTP/2, gRPC, XHTTP и т. п.) и у каждого соединения, переданного другим входом через `detour`, свой
`timeout` на заголовок протокола, считая от появления; в `limit` они не входят.

`limit` — сколько соединений входа может одновременно быть в этом промежутке. Пока предел занят,
вход не принимает новые соединения, они ждут в очереди ядра (`backlog`), как у перегруженного
сервера, а не получают отказ. Предел общий на вход для всех шардов. По умолчанию предела нет.
Разумное значение — от нескольких сотен до нескольких тысяч, смотря сколько клиентов подключается
одновременно.

На входах QUIC (`hysteria`, `hysteria2`, `tuic`, а также с транспортом `quic` или XHTTP поверх
HTTP/3) `limit` считает рукопожатия QUIC, на каждый шард,
и без настройки равен 256. Сверх половины предела клиент с ещё не проверенным адресом получает
Retry, который не стоит серверу состояния; на пределе новое соединение получает отказ. Так ведёт
себя quic-go.

`direct`, `redirect` и `tproxy` первого запроса не ждут: блок на них не действует. AnyTLS
дополнительно ограничен собственными 15 с, ShadowTLS v1 — сервером рукопожатия, к которому он
сразу проксирует соединение.

```yaml
inbounds:
  proxy-in:
    trojan:
      listen: :443
      users:
        - name: alice
          password: secret
      tls:
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem
    listener:
      first_request:
        timeout: 30s
        limit: 2048
```

## `detour`

`detour` — имя inbound, которому отдать соединение вместо маршрутизации. Это поле протокола, не
сокета, и оно есть у всех входов. Отдаётся то, что вход разобрал: у `direct` и `tproxy` — само
TCP-соединение, у прокси-протоколов — поток после их заголовка, у HTTP-прокси — и обычный
запрос (не `CONNECT`) вместе с ответом. Принимают такое соединение
[`shadowsocks`](../protocols/shadowsocks.md), [`socks`](../protocols/socks.md),
[`trojan`](../protocols/trojan.md) и [`vless`](../protocols/vless.md); остальным — ``this inbound cannot be a detour`` в журнале. `vless` поверх QUIC не
принимает его, а kTLS требует, чтобы переданное соединение было обычным TCP. UDP-поток тоже
передаётся: то, что вход разобрал, и адрес, на который слал клиент. Его принимают
[`shadowsocks`](../protocols/shadowsocks.md) и [`direct`](../protocols/direct.md), который
считает этот адрес своим; остальным — ``this inbound cannot be a UDP detour`` в журнале.

```yaml
inbounds:
  forward:
    direct:
      listen: :9388
      network: tcp
      detour: ss-in          # весь TCP с порта 9388 — входу ss-in
  ss-in:
    shadowsocks:
      listen: 127.0.0.1:8388
      method: 2022-blake3-aes-128-gcm
      password: 8JCsPssfgS8tiRwiMlhARg==
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
```

## Не поддерживается

- Устаревшие поля sing-box — ошибка загрузки с подсказкой
  (`` `sniff` is not an inbound field: sniffing is the `sniff` rule action ``):
  `sniff`, `sniff_override_destination`, `sniff_timeout` — сниффинг задаёт действие маршрута
  [`do: sniff`](../config/route/actions.md); `domain_strategy` — действие `do: resolve`;
  `udp_disable_domain_unmapping` — поле [`do: options`](../config/route/actions.md);
  `proxy_protocol`, `proxy_protocol_accept_no_header` — PROXY protocol не поддерживается.

Блоки `nat` и `auto_nft` есть только у [`tproxy`](../protocols/tproxy.md): это его настройки, а
не сокета.
