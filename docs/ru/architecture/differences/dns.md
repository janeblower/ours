[English](../../../architecture/differences/dns.md) | Русский

# DNS

У нас: синтаксис — `modules/dns/dns/src/syntax.rs`, серверы — `modules/dns/dns/src/transport*`,
`local.rs`, `hosts.rs`, `mdns.rs`, `fakeip.rs`; маршрутизатор запросов — `router.rs`; условия
DNS-правил компилирует `modules/routing/router/src/dns.rs`. Эталон: `dns/*`, `option/dns.go`,
`option/rule_dns.go` sing-box v1.14.4.

## Серверы

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `dhcp` | **нет**: в YAML нет вида; в рантайме — ``DNS server type `dhcp` is not supported (deferred)`` | `modules/dns/dns/src/transport.rs` | сделать: на роутере полезен upstream от провайдера по DHCP |
| `resolved` (systemd-resolved) и сервис `resolved` | **нет** | — | низкий приоритет: на десктопе Linux |
| `tailscale`, `openconnect`, `openvpn` | **нет** | — | придут с endpoint'ами |
| `local.prefer_go` | предупреждение | `modules/dns/dns/src/local.rs` | мусор: в эталоне выбор Go-резолвера против cgo |
| `local` с systemd-resolved | **иначе**: всегда `/etc/resolv.conf` и `/etc/hosts`, как эталон без resolved | `modules/dns/dns/src/local.rs` | низкий приоритет |
| `h3` (DoH3): кадры HTTP/3 | как клиент quic-go: один односторонний поток — управляющий с SETTINGS `{MAX_FIELD_SECTION_SIZE: 10485760}`; без потоков QPACK и grease; запрос — HEADERS, DATA, конец потока. Раньше (h3 0.0.8) — четыре потока (управляющий, кодер и декодер QPACK, grease) и SETTINGS со случайным grease-ID, `MAX_FIELD_SECTION_SIZE` 2⁶²−1 и нулевыми настройками WebTransport. QUIC и TLS прежние: ALPN `h3`, те же параметры транспорта | `modules/dns/dns/src/transport/quic.rs`, `libs/quinn-ext/src/h3.rs` | — (сделано) |
| `h3`: поля запроса | **иначе**: как раньше, `:method`, `:scheme`, `:authority`, `:path`, заголовки, `content-type`, `accept`, но каждое поле — литерал с литеральным именем, а quic-go (и прежний h3) ссылаются на статическую таблицу QPACK; quic-go ещё шлёт `content-length`, `accept-encoding: gzip` и `user-agent` | там же | низкий приоритет: секция полей под шифрованием QUIC |
| `h3`: GOAWAY | **иначе**: GOAWAY сервера читается и пропускается; следующий запрос берёт новое соединение, когда сервер закроет это. quic-go после GOAWAY новых потоков не открывает | там же | низкий приоритет: сервер после GOAWAY закрывает соединение |

## Действия

Маршрутизатор умеет все действия эталона (`route`, `route-options`, `reject`, `predefined`,
`evaluate`, `respond`) и режим `race` (`router.rs`), но YAML выражает только часть:

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `predefined` (ответ из конфигурации: `rcode`, `answer`, `ns`, `extra`) | **нет в YAML** | `modules/dns/dns/src/syntax.rs` (`dns_rule`) | сделать: `to: {answer: …}`; частично заменяется upstream'ом `hosts` |
| `evaluate` + `respond`, условия по ответу (`match_response`, `ip_accept_any`, `response_rcode`, `response_answer/ns/extra`) | **нет в YAML**; `match_response`, `response_*` в `match` — ошибка загрузки; `ip_accept_any` принимается, но без `evaluate` не совпадает | там же (`refuse_response_conditions`); схема их скрывает — `modules/dns/dns/src/schema.rs` (`DNS_RESPONSE_CONDITIONS`) | сделать: синтаксис для проверки ответа; `ip_accept_any` — отказывать до этого |
| `reject` `reply` | **нет**, как эталон | `modules/routing/router/src/dns.rs` | — |
| `reject.no_drop` | **нет в YAML** | `syntax.rs` (`reject`) | низкий приоритет |
| `route` на сервер `fakeip` | **иначе**: метка `do: fakeip` | дизайн | — |
| `route.speculative` без `race` | предупреждение при загрузке | `modules/routing/router/src/dns.rs` | — |

## Условия

| Что | Статус | Где | Оценка |
|---|---|---|---|
| Те же платформенные и нереализованные, что в `route` (`wifi_*`, `clash_mode`, `*_interface_address`, `preferred_by`, …) | **нет** | `modules/routing/router/src/dns.rs` (`unsupported`) | см. [routing.md](routing.md) |
| `outbound` | **иначе**: в эталоне устарело с 1.12 и удалено в 1.14 (сообщение `OUTBOUND_ITEM` в `router/src/dns.rs`); у нас — основной механизм резолверов выходов, с glob | `modules/dns/dns/src/syntax.rs` (`resolver_prefix`) | — (дизайн) |
| Адресные условия без `evaluate` (`ip_cidr`, `ip_is_private`, `rule_set_ip_cidr_accept_empty`) | **иначе**: «legacy mode» эталона — проверка ответа выбранного сервера; принимается, с предупреждениями устаревания | `modules/dns/dns/src/router.rs`, `crates/dns-types/src/rules.rs` | мусор после появления `evaluate` в YAML |
| `strategy` в действии `route` | устарело в эталоне (`LEGACY_RULE_STRATEGY`) | `crates/dns-types/src/rules.rs` | — |

## Клиент и кэш

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `independent_cache` | **иначе**: всегда `true` (устарело в эталоне 1.14); поле — ошибка с пояснением | `modules/dns/dns/src/syntax.rs` | — |
| `cache_capacity` меньше 1024 | поднимается до 1024, как эталон | `modules/dns/dns/src/client.rs` | — |
| `store_rdrc` | работает, с предупреждением об устаревании | `modules/system/cache/src/enabled.rs` | мусор после удаления в эталоне |
| Хранение кэша | **иначе**: журналы в каталоге, не bbolt | `modules/system/cache/src/enabled.rs` | — (дизайн) |

## Сверх эталона

`dns.listen` (собственные слушатели), `bootstrap` вместо `domain_resolver` у сервера, метка
`fakeip` с честными NXDOMAIN/NODATA, fake-адрес живого соединения не выдаётся другому домену
(`modules/dns/dns/src/fakeip.rs`, `Hold`), PTR к адресам пула отвечается из таблицы и не уходит
upstream'у (`answer_ptr`), HTTPS/SVCB с меткой — без `ipv4hint`/`ipv6hint`
(`client.rs`, `without_address_hints`), ответы настоящими адресами при `auto_nft`
(`RealAnswers`, `crates/api/src/dns.rs`).
