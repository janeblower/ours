[English](../../../usage/protocols/tun.md) | Русский

# `tun` (только inbound)

TUN-устройство Linux: всё, что система маршрутизирует в него, доходит до правил как обычные
соединения. С `auto_route` процесс сам ставит маршруты и `ip rule`, с `auto_redirect` —
ещё и таблицу nftables, которая уводит TCP мимо устройства прямо на локальный сокет. Совместим
с `tun` sing-box 1.14 на Linux: те же поля, те же номера таблиц, правил и меток.

Нужны права `CAP_NET_ADMIN`; для `auto_redirect` — nftables в ядре (`nf_tables`, `nft_redir`,
`nft_nat`, `nft_reject_inet`). Бинари `ip` и `nft` не запускаются: всё пишется через netlink.

## Поля

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `interface_name` | строка | `tunN`, N — на единицу больше наибольшего | Имя устройства |
| `address` | список префиксов | обязательно | Адреса устройства, IPv4 и/или IPv6, например `172.19.0.1/30` |
| `mtu` | число | `65535` | MTU устройства |
| `auto_route` | bool | `false` | Маршрут по умолчанию через устройство: таблица `iproute2_table_index` и правила |
| `strict_route` | bool | `false` | Семейство без адреса — недостижимо; с `auto_redirect` — то же для перенаправления |
| `route_address` | список префиксов | весь адресный диапазон | Что маршрутизировать в устройство вместо маршрута по умолчанию |
| `route_exclude_address` | список префиксов | — | Что исключить из маршрутов устройства |
| `include_interface` | список | — | Перехватывать только трафик, пришедший с этих интерфейсов; вместе с `exclude_interface` — ошибка |
| `exclude_interface` | список | — | Не перехватывать трафик с этих интерфейсов |
| `include_uid`, `include_uid_range` | число / строка `от:до` | — | Перехватывать только трафик этих пользователей |
| `exclude_uid`, `exclude_uid_range` | число / строка `от:до` | — | Не перехватывать трафик этих пользователей |
| `include_mac_address`, `exclude_mac_address` | список MAC | — | Только с `auto_redirect`: перехватывать (не перехватывать) по MAC отправителя |
| `loopback_address` | список адресов | — | TCP к этому адресу соединяется обратно с отправителем (как SideStore/StosVPN) |
| `dns_mode` | `disabled`, `native`, `hijack` | `hijack` с `auto_route`, иначе `disabled` | Перехват DNS, см. ниже |
| `dns_address` | список адресов | следующий за первым адресом `address` | DNS-сервер устройства |
| `iproute2_table_index` | число | `2022` | Таблица маршрутов `auto_route` |
| `iproute2_rule_index` | число | `9000` | Первый приоритет правил `auto_route`; заняты приоритеты до `+10` |
| `auto_redirect` | bool | `false` | nftables-перенаправление; требует `auto_route` |
| `auto_redirect_input_mark` | метка | `0x2023` | Метка, по которой UDP и ICMP идут в таблицу устройства |
| `auto_redirect_output_mark` | метка | `0x2024` | Метка собственных сокетов процесса |
| `auto_redirect_iproute2_fallback_rule_index` | число | `32768` | Правило после `main` и `default`: в таблицу устройства, если других маршрутов нет |
| `auto_redirect_reset_mark`, `auto_redirect_nfqueue` | метка, число | `0x2025`, `100` | Принимаются; предварительного сопоставления через nfqueue нет |
| `exclude_mptcp` | bool | `false` | MPTCP идёт мимо прокси; по умолчанию отбрасывается |
| `nat` | блок | см. [`tproxy`](tproxy.md#nat) | UDP NAT: `mapping`, `filtering`, `max_flows` |
| `stack` | `system`, `gvisor`, `mixed` | `system` | Принимается; стек всегда системный |

Время жизни UDP-потока без пакетов — `udp.timeout` блока [`listener`](../blocks/listen.md)
(по умолчанию `5m`; это `udp_timeout` sing-box); остальные поля `listener` у `tun` — ошибка. Метки пишутся числом или
строкой (`"0x2023"`). Устаревшие поля sing-box (`inet4_address` и
прочие `inet4_*`/`inet6_*`, `gso`, `endpoint_independent_nat`) — ошибка с подсказкой; поля
Android (`include_package`, `exclude_package`, `include_android_user`) и `platform` — ошибка.

## Как трафик доходит до правил

Системный стек, как у sing-tun: TCP из устройства переписывается на слушатель ядра на адресе
устройства, UDP читает и отвечает сам процесс, ICMP echo отвечается на месте. Вход в правилах
— `inbound: <имя>`, тип `tun`; источник и назначение — исходные.

**`auto_route`.** Маршрут по умолчанию (или `route_address` без `route_exclude_address`) в
таблице `iproute2_table_index` и правила с приоритета `iproute2_rule_index`:
трафик самого хоста без привязанного адреса и транзитный трафик идут в устройство, более
точные маршруты `main` (кроме DNS на порт 53) — нет. Собственные соединения процесса не
должны попасть обратно — для этого нужен `route.auto_detect_interface: true` (или
`auto_redirect`, который метит сокеты сам).

**`auto_redirect`.** Таблица nftables `inet ours-tun`: TCP с перехватываемых интерфейсов и
самого хоста перенаправляется (`redirect`) на локальный слушатель, UDP и ICMP помечаются
`auto_redirect_input_mark` и уходят в устройство. Все сокеты процесса получают
`auto_redirect_output_mark`, поэтому `route.default_mark` и `dial.fwmark` выходов вместе с
`auto_redirect` — ошибка; `auto_nft` у `tproxy` — тоже. Адреса хоста в таблице обновляются
раз в 5 секунд. На OpenWrt (есть `fw4`) правила, пропускающие трафик устройства, пишутся в
`/etc/nftables.d` с `fw4 reload`.

**DNS.** С `dns_mode: hijack` (и `native`) DNS к `dns_address` по умолчанию — к адресу,
следующему за адресом устройства (`172.19.0.2` для `172.19.0.1/30`), — отвечается как действие
`hijack-dns` до всех правил. Если `dns_address` задан, такой DNS обычный и нужен свой
`hijack-dns` в правилах. С `auto_redirect` и `hijack` DNS на порт 53 к любому серверу с
перехватываемых интерфейсов и самого хоста перенаправляется на этот адрес. `native` не
настраивает systemd-resolved.

При остановке маршруты, правила и таблица nftables удаляются, устройство исчезает. Reload с
изменённым входом подхватывает устройство без перерыва. Если процесс убит (SIGKILL, OOM),
устройство с его маршрутами убирает ядро, а таблица `inet ours-tun` и правила остаются и с
`auto_redirect` уводят весь TCP хоста в закрытый порт. Их убирает следующий `ours run` или
[`ours clean`](../cli.md#clean); см. [запуск как служба](../install.md#запуск-как-служба).

## Ограничения производительности

`tun` передаёт пакеты по одному и без offload, поэтому тратит больше CPU, чем sing-tun на Linux.
Это заметно на роутерах с большим транзитным трафиком, на слабых процессорах, при множестве
TCP-соединений и при плотном UDP. Как этого избежать:

- `auto_redirect: true`: TCP идёт мимо устройства, через него проходят только UDP и ICMP;
- на роутере — вход [`tproxy`](tproxy.md) (TCP и UDP) или [`redirect`](redirect.md) (только
  TCP) вместо `tun`;
- не уменьшать `mtu` без нужды.

## Не поддерживается

`netns`, `route_address_set`, `route_exclude_address_set` — `not implemented yet`.
Предварительное сопоставление `auto_redirect` через nfqueue и правила для Docker не ставятся.

## Пример

```yaml
inbounds:
  tun-in:
    tun:
      interface_name: tun0
      address: [172.19.0.1/30, "fdfe:dcba:9876::1/126"]
      auto_route: true
      auto_redirect: true
      strict_route: true
      route_exclude_address: [192.168.0.0/16]
outbounds:
  direct:
    direct:
  proxy:
    socks:
      server: 192.0.2.10:1080
dns:
  upstreams:
    local:
      udp: 1.1.1.1
  final:
    upstream: local
route:
  auto_detect_interface: true
  rules:
    - match:
        ip_is_private: true
      to:
        outbound: direct
  final:
    outbound: proxy
```
