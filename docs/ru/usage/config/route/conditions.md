[English](../../../../usage/config/route/conditions.md) | Русский

# Условия правил

Всё, что можно писать в `match` правил `route`. Как условия сочетаются и как записывается логика —
[Правила](rules.md). Почти все условия принимают одно значение или список; список означает «любое
из».

## Соединение

| Условие | Совпадает, если |
|---|---|
| `inbound` | Соединение пришло на один из этих входов (по имени) |
| `network` | Сеть: `tcp` или `udp`; другое значение — ошибка |
| `ip_version` | Версия IP назначения: `4` или `6` |
| `auth_user` | Имя пользователя, под которым клиент вошёл на вход (`users` у протокола) |
| `protocol` | Протокол, найденный сниффингом: `tls`, `http`, `quic`, `dns`, `stun`, `bittorrent`, `dtls`, `ssh`, `rdp`, `ntp`; другое значение — ошибка |
| `client` | Клиент, найденный сниффингом (по отпечатку TLS или QUIC) |

`protocol`, `client` и доменные условия по сниффингу работают только после `do: sniff` — см.
[Действия](actions.md#сниффинг-sniff).

## Назначение

| Условие | Совпадает, если |
|---|---|
| `domain` | Домен назначения равен одному из значений |
| `domain_suffix` | Домен оканчивается одним из значений: `example.org` совпадает с `example.org` и `a.example.org` |
| `domain_keyword` | Домен содержит подстроку |
| `domain_regex` | Домен совпадает с регулярным выражением |
| `ip_cidr` | IP назначения в одной из подсетей: `10.0.0.0/8`, `2001:db8::/32`, `1.2.3.4` |
| `ip_is_private` | `true`: IP назначения частный (RFC 1918, loopback, link-local и т. п.) |
| `port` | Порт назначения: `443` или `[80, 443]` |
| `port_range` | Диапазон портов: `"1000:2000"`, `":1024"`, `"8000:"` |

Домен назначения известен, если клиент сам прислал домен, если адрес взят из пула fakeip, если домен
нашёл сниффинг, или если включён `dns.reverse_mapping` и адрес пришёл в ответе встроенного DNS. Для
соединения на голый IP без этого доменные условия ложны.

IP назначения известен, если клиент прислал IP, или после действия
[`do: resolve`](actions.md#резолв-resolve).

## Источник

| Условие | Совпадает, если |
|---|---|
| `source_ip_cidr` | IP источника в одной из подсетей |
| `source_ip_is_private` | `true`: IP источника частный |
| `source_port`, `source_port_range` | Порт источника, как `port` и `port_range` |
| `source_mac_address` | MAC-адрес источника: `aa:bb:cc:dd:ee:ff` |
| `source_hostname` | Имя хоста источника из аренды DHCP |

`source_mac_address` и `source_hostname` берутся из таблицы соседей и файлов аренды DHCP
(`route.dhcp_lease_files`); работают для клиентов из той же сети.

## Локальный процесс

Для соединений, открытых программами на этой же машине (Linux):

| Условие | Совпадает, если |
|---|---|
| `process_name` | Имя исполняемого файла процесса |
| `process_path` | Полный путь к исполняемому файлу |
| `process_path_regex` | Путь совпадает с регулярным выражением |
| `user` | Имя пользователя, от которого работает процесс |
| `user_id` | UID процесса |

## Хост

| Условие | Совпадает, если |
|---|---|
| `network_type` | Тип текущей сети по умолчанию: `wifi`, `cellular`, `ethernet`, `other` |

## Rule-set'ы

| Условие | Совпадает, если |
|---|---|
| `rule_set` | Совпало хотя бы одно правило одного из названных rule-set'ов |
| `rule_set_ip_cidr_match_source` | `true`: условия `ip_cidr` внутри rule-set'ов проверяют IP источника, а не назначения |
| `geoip`, `geosite` | Сокращение: `geoip: ru` — это `rule_set: geoip-ru`, `geosite: google` — `rule_set: geosite-google`; у `source_geoip` такого сокращения нет, это ошибка |

Встроенных баз GeoIP и GeoSite нет: rule-set с соответствующим именем нужно объявить в
[`rule_sets`](../rule-sets.md) — из `.srs` или из кода базы V2Ray/Xray `geosite.dat`/`geoip.dat`
([формат `dat`](../rule-sets.md#базы-v2rayxray-dat)). Отсутствующий rule-set — ошибка загрузки:

```yaml
rule_sets:
  geosite-google:
    remote: https://example.org/geosite-google.srs

route:
  rules:
    - match:
        geosite: google
      to:
        outbound: proxy
  final:
    outbound: direct
```

## Не поддерживаются

Эти условия sing-box известны, но конфигурация с ними не загружается — `check` и `run`
завершаются ошибкой с причиной:

| Условие | Почему |
|---|---|
| `wifi_ssid`, `wifi_bssid` | Состояние Wi-Fi доступно только на Android, Apple и Windows |
| `network_is_expensive`, `network_is_constrained` | Система не сообщает о лимитных сетях |
| `package_name`, `package_name_regex` | Только Android |
| `clash_mode` | Нет Clash API |
| `interface_address`, `network_interface_address`, `default_interface_address` | Не поддерживаются |
| `preferred_by` | Не поддерживается |

Поля `invert`, `type`, `mode`, `rules` — ошибка: логика пишется узлами `any`, `all`, `not`.
