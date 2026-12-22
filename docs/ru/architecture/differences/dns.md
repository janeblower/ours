[English](../../../architecture/differences/dns.md) | Русский

# DNS

У нас: синтаксис — `modules/dns/dns/src/syntax.rs`, серверы — `modules/dns/dns/src/transport*`,
`local.rs`, `hosts.rs`, `mdns.rs`, `fakeip.rs`; маршрутизатор запросов — `router.rs`; условия
DNS-правил компилирует `modules/routing/router/src/dns.rs`. Эталон: `dns/*`, `option/dns.go`,
`option/rule_dns.go` sing-box v1.14.4.

## Серверы

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `dhcp` | **нет**: в YAML нет вида; в рантайме — ``DNS server type `dhcp` is not supported (deferred)`` | `modules/dns/dns/src/transport.rs` | не доделано |
| `resolved` (systemd-resolved) и сервис `resolved` | **нет** | — | редко нужно: на десктопе Linux |
| `tailscale`, `openconnect`, `openvpn` | **нет** | — | редко нужно: вместе с endpoint'ами |
| `local.prefer_go` | **молча**: предупреждение | `modules/dns/dns/src/syntax.rs` | мусор: в эталоне выбор Go-резолвера против cgo |
| `local` с systemd-resolved | **иначе**: всегда `/etc/resolv.conf` и `/etc/hosts`, как эталон без resolved | `modules/dns/dns/src/local.rs` | редко нужно |
| `h3`: поля запроса | **иначе**: `:method`, `:scheme`, `:authority`, `:path`, заголовки, `content-type`, `accept`, но каждое поле — литерал с литеральным именем, а quic-go ссылается на статическую таблицу QPACK; quic-go ещё шлёт `content-length`, `accept-encoding: gzip` и `user-agent` | там же | редко нужно: секция полей под шифрованием QUIC |
| `h3`: GOAWAY | **иначе**: GOAWAY сервера читается и пропускается; следующий запрос берёт новое соединение, когда сервер закроет это. quic-go после GOAWAY новых потоков не открывает | там же | редко нужно: сервер после GOAWAY закрывает соединение |

## Действия

У маршрутизатора есть `route`, `route-options` и `reject` эталона (`router.rs`) и своя метка
`fakeip`:

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `predefined` (ответ из конфигурации: `rcode`, `answer`, `ns`, `extra`) | **нет**: не поддерживается; в YAML нет синтаксиса, компилятор правил отказывает (`unknown DNS rule action`) | `modules/dns/dns/src/syntax.rs` (`dns_rule`), `modules/routing/router/src/dns.rs` | редко нужно: фиксированные адреса отвечает upstream `hosts` |
| `evaluate` + `respond`, `race`, `speculative`, условия по ответу (`match_response`, `response_rcode`, `response_answer/ns/extra`) | **нет**: не поддерживается; в YAML `match_response`, `response_*` в `match` и `race` — ошибка загрузки, `speculative` принимается с предупреждением, что ни на что не влияет | там же (`refuse_response_conditions`); схема их скрывает — `modules/dns/dns/src/schema.rs` (`DNS_RESPONSE_CONDITIONS`) | — (дизайн): правило выбирает upstream до ответа; ответ своего upstream'а проверяют адресные условия legacy-режима |
| `reject` `reply` | **нет**, как эталон | `modules/routing/router/src/dns.rs` | — |
| `reject.no_drop` | **нет**: нет в YAML | `syntax.rs` (`reject`) | редко нужно |
| `route` на сервер `fakeip` | **иначе**: метка `do: fakeip` | дизайн | — |

## Условия

| Что | Статус | Где | Оценка |
|---|---|---|---|
| Те же платформенные и нереализованные, что в `route` (`wifi_*`, `clash_mode`, `*_interface_address`, `preferred_by`, …) | **нет** | `modules/routing/router/src/dns.rs` (`unsupported`) | см. [routing.md](routing.md) |
| `outbound` | **иначе**: в эталоне устарело с 1.12 и удалено в 1.14 (сообщение `OUTBOUND_ITEM` в `router/src/dns.rs`); у нас — основной механизм резолверов выходов, с glob | `modules/dns/dns/src/syntax.rs` (`resolver_prefix`) | — (дизайн) |
| Адресные условия (`ip_cidr`, `ip_is_private`, `ip_accept_any`, `rule_set_ip_cidr_accept_empty`) | **иначе**: «legacy mode» эталона — проверка ответа выбранного сервера; принимается, с предупреждениями устаревания эталона | `modules/dns/dns/src/router.rs`, `crates/dns-types/src/rules.rs` | — (дизайн): единственный способ проверить ответ, `evaluate` не поддерживается |
| `strategy` в действии `route` | **есть**: устарело в эталоне (`LEGACY_RULE_STRATEGY`) | `crates/dns-types/src/rules.rs` | — |

## Клиент и кэш

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `independent_cache` | **иначе**: всегда `true` (устарело в эталоне 1.14); поле — ошибка с пояснением | `modules/dns/dns/src/syntax.rs` | — |
| `cache_capacity` меньше 1024 | **есть**: поднимается до 1024, как у эталона | `modules/dns/dns/src/client.rs` | — |
| `store_rdrc` | **есть**: с предупреждением об устаревании | `modules/system/cache/src/enabled.rs` | мусор после удаления в эталоне |
| Отрицательный ответ в кэше | **иначе**: хранится по TTL и минимуму своей SOA, но не дольше 3 ч (RFC 2308 §5); эталон хранит столько, сколько велит SOA | `modules/dns/dns/src/client.rs` (`MAX_NEGATIVE_TTL`) | — |
| Хранение кэша | **иначе**: журналы в каталоге, не bbolt | `modules/system/cache/src/enabled.rs` | — (дизайн) |
| Отрицательные ответы (NXDOMAIN, NODATA) | **иначе**: хранятся по TTL из SOA, но не дольше 3 ч (RFC 2308 §5); эталон хранит их столько, сколько говорит SOA | `modules/dns/dns/src/client.rs` (`MAX_NEGATIVE_TTL`) | — (SOA сервера не должна закреплять отсутствие имени на дни) |

## Сверх эталона

`dns.listen` (собственные слушатели), `bootstrap` вместо `domain_resolver` у сервера, метка
`fakeip` с честными NXDOMAIN/NODATA, fake-адрес живого соединения не выдаётся другому домену
(`modules/dns/dns/src/fakeip.rs`, `Hold`), PTR к адресам пула отвечается из таблицы и не уходит
upstream'у (`answer_ptr`), HTTPS/SVCB с меткой — без `ipv4hint`/`ipv6hint`
(`client.rs`, `without_address_hints`), ответы настоящими адресами при `auto_nft`
(`RealAnswers`, `crates/api/src/dns.rs`).
