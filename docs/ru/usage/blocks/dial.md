[English](../../../usage/blocks/dial.md) | Русский

# Блок `dial`

Как outbound открывает соединение к своему серверу (а `direct` — к цели): через какой
интерфейс, с какой меткой, через какой другой outbound. Есть только у outbound; у inbound
параметры сокета — [поля прослушивания](listen.md).

Блок принимают все outbound: `direct`, `socks`, `http`, `shadowsocks`, `trojan`, `vless`,
`anytls`, `shadowtls`, `hysteria`, `hysteria2`, `tuic`.

## Поля

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `detour` | имя outbound | — | Открывать соединение через другой outbound (цепочка прокси) |
| `interface` | строка | — | Привязать сокет к интерфейсу (`SO_BINDTODEVICE`) |
| `fwmark` | число | метка по умолчанию | Метка `SO_MARK` для policy routing |
| `netns` | имя | — | Сетевое пространство имён из секции `network_namespaces` |
| `bind` | блок | — | Исходные адреса: `inet4` — для IPv4, `inet6` — для IPv6, `no_port` — `IP_BIND_ADDRESS_NO_PORT` (порт выбирается при `connect`) |
| `reuse_addr` | bool | `false` | `SO_REUSEADDR` |
| `connect_timeout` | длительность | `5s` | Предел установления TCP-соединения |
| `tcp` | блок | — | `fast_open` (TCP Fast Open), `multi_path` (MPTCP), `congestion` — алгоритм управления перегрузкой (`TCP_CONGESTION`, например `bbr`, `cubic`), `keep_alive` — `false` выключает, блок `{idle, interval}` задаёт простой до первой пробы и интервал между пробами. Тот же блок, что в [`listener`](listen.md) |
| `udp` | блок | — | `fragment` — разрешить фрагментацию исходящих UDP-датаграмм (по умолчанию `true` у `direct`) |
| `interfaces` | блок | — | Выбор интерфейса по типу сети, см. ниже |
| `fallback_delay` | длительность | `300ms` / `250ms` | Через сколько пробовать запасной интерфейс (`300ms`) и следующий адрес домена ([Happy Eyeballs](#happy-eyeballs), `250ms`) |

Длительности — строки вида `300ms`, `5s`, `1m`. Значение `dial` — блок полей; другое значение
(строка, число) — ошибка `dial: expected a mapping`.

### `detour`

Соединение к серверу открывается через указанный outbound — так строятся цепочки
(`a → b → интернет`) и, например, связка Shadowsocks поверх [ShadowTLS](../protocols/shadowtls.md).
Цель `detour` — имя outbound или группы. У `direct` `detour` запрещён: `` `detour` is not
supported in direct context ``.

### Happy Eyeballs

TCP-соединение к домену, который dialer разрешил сам, идёт по RFC 8305 (Happy Eyeballs v2):
адреса берутся по очереди семейств, начиная с семейства первого адреса из ответа DNS
(IPv6, IPv4, IPv6, …); каждая следующая попытка начинается через `fallback_delay` (по умолчанию
`250ms`, не меньше `10ms`) или сразу, как только предыдущая провалилась, — семейство без
маршрута не задерживает соединение. Побеждает первая установленная попытка, остальные
закрываются. Адреса IP-цели и адреса от действия `resolve` перебираются по одному.

### `tcp.congestion`

Алгоритм должен быть в `/proc/sys/net/ipv4/tcp_available_congestion_control`, иначе загрузка
завершится ошибкой `` tcp_congestion: `bbr` is not available in this kernel (available: reno
cubic); load it with `modprobe tcp_bbr` ``. Алгоритм не из
`net.ipv4.tcp_allowed_congestion_control` требует `CAP_NET_ADMIN`. Без поля — алгоритм системы
по умолчанию; общий для всех сокетов ядра — `route.dial.tcp.congestion`.

```yaml
dial:
  tcp:
    congestion: bbr
```

### `fwmark` и `auto_nft`

Если у tproxy-входа включён `auto_nft`, `fwmark` outbound'а не должен задевать биты его маски
(`auto_nft.mark`): загрузка завершится ошибкой.

### `interfaces`

```yaml
dial:
  interfaces:
    strategy: fallback
    type: [wifi]
    fallback: [cellular]
  fallback_delay: 300ms
```

`strategy` как в sing-box: `default` — интерфейс по умолчанию, ограниченный `type`; `fallback` —
сначала `type`, затем `fallback` через `fallback_delay`; `hybrid` — все подходящие интерфейсы
параллельно. Типы — `wifi`, `cellular`, `ethernet`, `other`; тип интерфейса определяется по
sysfs. Нельзя вместе с `interface`, `bind`, `tcp.fast_open`; рядом с `interface: eth0` блок
читается как выбор: один конкретный интерфейс или правило выбора. `fallback_delay` стоит рядом, а не
внутри: он же задаёт паузу перед вторым семейством адресов.

## Не поддерживается

- `protect_path` — `` dial: `protect_path` is not implemented yet ``.
- `domain_resolver`, `domain_strategy` — каким DNS-сервером разрешать имя сервера outbound'а,
  задают правила `dns.rules` с условием `outbound`, см.
  [Резолверы для выходов](../config/dns/rules.md#резолверы-для-выходов).
- Имена sing-box `bind_interface` и `routing_mark` — ошибка с подсказкой
  (`` `bind_interface` is `interface` here ``); пишутся `interface` и `fwmark`. Так же для
  сгруппированных полей: `` `network_strategy` is `interfaces.strategy` ``,
  `` `disable_tcp_keep_alive` is `tcp.keep_alive: false` ``.

## `outbounds.defaults`

Outbound с именем `defaults` не создаётся: его блоки — значения по умолчанию для всех outbound,
включая серверы подписок. Блок `dial` из `defaults` получает каждый outbound; остальные блоки
(`tls`, `mux`, …) дополняют только те outbound, у которых такой блок уже есть. Свои поля
outbound'а важнее унаследованных.

## Пример

```yaml
outbounds:
  defaults:
    dial:
      connect_timeout: 10s
  wan2:
    direct:
    dial:
      interface: eth0
      fwmark: 0x10
      tcp:
        keep_alive:
          idle: 5m
  chained:
    socks:
      server: 127.0.0.1:1080
    dial:
      detour: wan2
route:
  final:
    outbound: chained
```

Описание модуля для разработчиков — `../../architecture/modules/dial.md`.
