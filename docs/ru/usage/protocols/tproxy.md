[English](../../../usage/protocols/tproxy.md) | Русский

# `tproxy` (только inbound)

Прозрачный прокси Linux: принимает TCP-соединения и UDP-пакеты, которые nftables/iptables
перенаправили на него правилом `tproxy`, с исходным адресом назначения. Применяется на
роутере, чтобы проксировать трафик устройств без их настройки. Совместим с `tproxy` sing-box;
`nat` и `auto_nft` — расширения ours.

Правила перехвата можно написать самому или поручить процессу (`auto_nft`).

## Поля

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `network` | `tcp`, `udp` или список | оба | Что принимать |
| `nat` | блок | см. ниже | Поведение UDP NAT; `udp_nat` — ошибка с подсказкой |
| `auto_nft` | блок | — | Таблица nftables и policy routing, которые ставит процесс |

Сокетные настройки — блок [`listener`](../blocks/listen.md); `udp.timeout` в нём — время жизни
UDP-потока без пакетов.

### `nat`

| Поле | Значения | По умолчанию | Значение |
|---|---|---|---|
| `mapping` | `endpoint_independent`, `address_dependent`, `address_and_port_dependent` | `endpoint_independent` | Когда для нового адресата клиента заводится новый поток (RFC 4787) |
| `filtering` | те же | `endpoint_independent` | От каких адресов ответы пропускаются клиенту |
| `max_flows` | число | `4096` | Сколько UDP-потоков держать; при переполнении вытесняются старые |

`endpoint_independent` для обоих — Full Cone NAT, нужный играм и звонкам.

## `auto_nft`

Процесс сам пишет таблицу `inet ours` (через netlink, без бинарей `nft`/`ip`) и правило
policy routing, доставляющее помеченные пакеты на локальный сокет. Нужны права
`CAP_NET_ADMIN` и модули `nft_tproxy`, `nf_tproxy_ipv4/6`, а чтобы сбросить потоки, которые
таблица теперь перехватывает, — `nf_conntrack_netlink`. Сбрасываются они и при старте, и при
перезагрузке: соединение, шедшее мимо прокси, со следующего пакета идёт в него и рвётся. Не
сбрасываются потоки к самому хосту, от исключённых источников и, без `router`, от хоста, а с
`reload: {connections: keep}` — никакие. При остановке таблица и маршрут
удаляются. После аварийного завершения (SIGKILL, OOM) они остаются и уводят трафик LAN и её DNS
в закрытый порт; их убирает следующий `ours run` или [`ours clean`](../cli.md#clean), см.
[запуск как служба](../install.md#запуск-как-служба).

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `interfaces` | строка или список | обязательно | Входящие интерфейсы, трафик с которых перехватывается |
| `capture` | `rules`, `all` | `rules` | Что перехватывать, см. ниже |
| `router` | bool | `false` | Перехватывать и трафик самого роутера |
| `dns` | bool | `false` | DNS на порт 53 с `interfaces` (и с `127.0.0.1`/`::1` при `router`) — на `dns.listen` |
| `exclude` | список адресов/подсетей | — | Источники, которые не перехватываются никогда |
| `fakeip_for_direct` | bool | `false` | Отдавать fakeip и тем доменам, что уходят напрямую |
| `mark` | строка `значение/маска` | `0x1000000/0x3000000` | Метка перехвата; бит маски вне значения — метка собственных сокетов процесса |
| `route_table` | число | `100` | Таблица policy routing; `0`, `253`–`255` запрещены |

**Что перехватывается.** Цель «в ядро» — то, что может обработать ядро без процесса: outbound
`direct` без блока `dial` и действие маршрута `to: bypass`. С `capture: rules` перехватываются
пулы fakeip на всех портах и адреса, подсети и порты из правил `route`, которые могут вести не
в ядро; остальное ядро маршрутизирует само. С `capture: all` перехватывается всё, кроме того,
что правила заведомо ведут в ядро. Решение принимается по первому пакету потока.

**DNS.** Без `auto_nft` или с `fakeip_for_direct: true` DNS-правило `fakeip` отдаёт fakeip
всегда. С `auto_nft` и `fakeip_for_direct: false` домен, который правила маршрута отправят в
ядро, получает настоящий адрес — его трафик идёт мимо процесса.

Проверки при загрузке: `auto_nft` — только у одного tproxy-входа; при `dns` у `dns.listen`
должен быть подстановочный адрес или адрес интерфейса, а при `router` — ещё и подстановочный
или loopback; `dial.fwmark` любого outbound'а не должен задевать маску `mark`. Reload,
обновление rule-set'ов и подписок пересчитывают набор перехвата.

`detour` и `listener.netns` — как у всех входов ([listener](../blocks/listen.md)). В другом
пространстве имён перехват настраивается там же, поэтому `netns` вместе с `auto_nft` — ошибка
(``netns: auto_nft sets up the process's own namespace, not the listener's``).

## Пример

```yaml
inbounds:
  transparent:
    tproxy:
      listen: ":7895"
      nat:
        mapping: endpoint_independent
        filtering: endpoint_independent
        max_flows: 8192
      auto_nft:
        interfaces: [br-lan]
        capture: rules
        router: true
        dns: true
        exclude: [192.168.1.50, 192.168.1.64/28]
outbounds:
  direct:
    direct:
  proxy:
    socks:
      server: 192.0.2.10:1080
dns:
  listen: ":53"
  upstreams:
    local:
      udp: 1.1.1.1
  final:
    upstream: local
route:
  rules:
    - match:
        ip_is_private: true
      to:
        outbound: direct
  final:
    outbound: proxy
```

Без `auto_nft` правила nftables пишутся вручную, а вход — просто `tproxy: {listen: ":7895"}`.
Секции `dns` и `route` описаны в [конфигурации](../config/README.md).
