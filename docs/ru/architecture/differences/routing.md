[English](../../../architecture/differences/routing.md) | Русский

# Маршрутизация и правила

У нас: синтаксис — `modules/routing/router/src/syntax.rs`, сборка условий —
`modules/routing/router/src/lib.rs` (`default`, `unsupported`), действия — там же (`action`),
rule-set'ы — `rule_set.rs`, `remote.rs`; процессные условия — `modules/routing/rule-process`.
Эталон: `option/rule.go`, `option/rule_action.go`, `route/rule/*` sing-box v1.14.4.

## Условия правил `route`

Все поля `option/rule.go` из v1.14.4 декодируются; отказ — при сборке правила (`parse rule[N]: …`).

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `wifi_ssid`, `wifi_bssid` | **нет** | `router/src/lib.rs` (`unsupported`) | платформа (Android/Apple/Windows); на Linux можно через NetworkManager/iwd — редко нужно |
| `network_is_expensive`, `network_is_constrained` | **нет** | там же | платформа |
| `package_name`, `package_name_regex` | **нет** | `modules/routing/rule-process/src/lib.rs` | платформа (Android) |
| `clash_mode` | **нет** | `router/src/lib.rs` | мусор, пока нет Clash API (см. [other.md](other.md)) |
| `interface_address`, `network_interface_address`, `default_interface_address` | **нет** | там же | не доделано: адреса интерфейсов уже читает `crates/runtime/src/host.rs` |
| `preferred_by` | **нет**: ``not implemented yet`` | там же | не доделано |
| `geoip`, `source_geoip`, `geosite` как базы | **иначе**: сокращение для rule-set'ов `geoip-<x>`/`geosite-<x>`; сами базы `.dat` читаются как rule-set'ы формата `dat` | `router/src/syntax.rs` (`conditions`), `router/src/dat.rs` | — (в sing-box базы удалены в 1.12) |
| `rule_set_ipcidr_match_source` (старое имя) | **нет**, как в эталоне | `router/src/lib.rs` | мусор |
| `user`, `user_id`, `process_*` | есть (Linux, через `inet_diag`/procfs) | `modules/routing/rule-process` | — |
| `dns_server_address`, `dns_search_domain` (и в `dns.rules`) | **нет**: ``unknown field`` | — (не декодируются) | не доделано |
| `source_mac_address`, `source_hostname` | есть (соседи и аренда DHCP) | `router/src/item.rs` | — |
| `domain`, `domain_suffix`, `domain_keyword` с заглавными буквами | **иначе**: приводятся к нижнему регистру при сборке правила, `Example.com` совпадает с `www.example.com`; в sing-box такая запись не совпадает никогда (имя сравнивается в нижнем регистре) | `router/src/item.rs` (`domain`, `domain_keyword`) | — (мёртвое правило — опечатка, а не выбор) |

## Действия

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `route` с route-options: `tls.fragment`, `tls.spoof` (в sing-box `tls_fragment*`, `tls_record_fragment`, `tls_spoof*`) | **нет**: ``…: not implemented yet`` | `router/src/lib.rs` (`route_options`) | не доделано: фрагментация уже есть в блоке `tls` выхода, нужно протащить из правила |
| `resolve.server` | **иначе**: запрещён в YAML, сервер выбирают `dns.rules` с `outbound` | `router/src/syntax.rs` (`do_action`) | — (дизайн) |
| `reject` `reply` | **есть**: для TCP/UDP — ошибка, как у эталона | `modules/system/dispatch/src/lib.rs` | — |
| `reject.no_drop` | **нет**: нет в YAML, всегда `false` | `router/src/syntax.rs` (`reject`) | редко нужно |
| `bypass` без outbound в процессе | **иначе**: правило пропускается, проверка идёт дальше; при `final: bypass` соединение уходит в синтетический `direct` с именем `bypass` | `crates/api/src/route.rs` (`Action::Bypass { outbound: None }`), `crates/native-config/src/rules.rs` (`Final::Bypass`) | — |
| `bypass` с outbound | **нет**: недоступен из YAML | `router/src/syntax.rs` (`target`) | редко нужно |
| `hijack-dns`, `sniff`, `resolve`, `route-options` | есть | — | — |

## `route`

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `route.dial.interfaces.strategy` и др. без `auto_detect_interface`/`route.dial.interface` | **нет**: отказ при сборке | `crates/kernel/src/instance.rs` (`reject_unimplemented`) | — (как у эталона на платформах без монитора) |
| `tcp_half_close_timeout` | **сверх эталона**: полузакрытое TCP-соединение закрывается после простоя оставшегося направления (60 с по умолчанию); эталон ждёт закрытия второй стороны бесконечно | `crates/relay/src/lib.rs` (`relay_stream_ended`), `crates/api/src/dispatch.rs` (`HALF_CLOSE_TIMEOUT`) | — |
| Открытие исходящего | **сверх эталона**: исходящему дано 60 с на открытие TCP-соединения или UDP-потока вместе с рукопожатием с прокси, затем входящее соединение закрывается; эталон ждёт прокси, пока тот держит соединение | `modules/system/dispatch/src/lib.rs` (`CONNECT_TIMEOUT`) | — (прокси, который принял соединение и молчит, не должен держать клиента вечно) |
| `default_domain_resolver`, `rule_set`, `geoip`, `geosite` | **иначе** (дизайн) | `crates/native-config/src/rules.rs` | — |

## Rule-set'ы

| Что | Статус | Где | Оценка |
|---|---|---|---|
| Условия внутри набора: `package_name*`, `wifi_*`, `network_is_*`, `network_interface_address`, `default_interface_address` | **нет** (inline и binary) | `router/src/rule_set.rs` (`unsupported`, `binary_default`) | см. условия правил `route` |
| Правила AdGuard в `.srs` | есть (`ITEM_ADGUARD_DOMAIN`) | `libs/srs/src/binary.rs`, `router/src/rule_set.rs` | — |
| `http_client` с dial-опциями кроме `detour` | **нет** | `router/src/remote.rs` (`download_client`) | не доделано |
| `http_client` `version: 3` (HTTP/3) | **нет**: отказ при загрузке конфигурации; HTTP/1.1 и HTTP/2 с откатом и без есть | там же | не доделано |
| `http_client.engine: apple` | **нет** | там же (`http_client`) | платформа |
| `download_detour` (старое имя) | **иначе**: в YAML это `via` | `router/src/syntax.rs` (`remote_rule_set`) | — |
| Формат `source` с версиями правил | есть | `router/src/options` (`parse_rule_set`) | — |

## Xray

| Что | Статус | Оценка |
|---|---|---|
| `domainStrategy: IPIfNonMatch`/`IPOnDemand` | **иначе**: `do: resolve` в нужном месте списка | — |
| `geosite:`/`geoip:` с `.dat` | **иначе**: `geosite.dat`/`geoip.dat` — rule-set'ы `format: dat` с `category` в синтаксисе Xray (`cn`, `google@cn`, `!cn`), матчатся движком rule-set'ов; правило ссылается на них `rule_set` или `geosite:`/`geoip:` по имени набора, `ext:файл:код` нет | — |
| `domainMatcher: mph` | **иначе**: домены — в succinct trie, как у `.srs` | — (дизайн) |
| `geosite:`/`geoip:` в правилах из Xray-подписок | **нет**: подписки дают только серверы, правила `routing` не импортируются | — |
| Условия `attrs`, `user` по email | **нет**; `auth_user` — по имени пользователя | редко нужно |
| Балансировщики, `observatory` | **иначе**: [группы](groups.md) | — |
