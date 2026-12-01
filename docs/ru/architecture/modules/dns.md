[English](../../../architecture/modules/dns.md) | Русский

# `dns`

DNS экземпляра: серверы (транспорты), кеш перед ними, DNS-роутер, выбирающий сервер по правилам,
FakeIP и слушатели `dns.listen`. Порт `dns/` sing-box 1.14.4.

| | |
|---|---|
| Крейт | `ours-mod-dns`, `modules/dns/dns` |
| Feature бинарника | `dns` (включает `router`); транспорты `dns-udp`, `dns-tcp`, `dns-tls`, `dns-https`, `dns-quic`, `dns-h3`, `dns-local`, `dns-mdns`, `dns-hosts`, `dns-fakeip` |
| Features крейта | `udp` (+`tcp`), `tcp`, `tls`, `https` (`ours-http`), `quic` (`ours-quic`), `h3` (`ours-quinn-ext`, `ours-quic`); `dns-tls`, `dns-https`, `dns-quic`, `dns-h3` бинарника включают реализацию TLS (`ours-mod-tls/implementation`, для QUIC ещё `quic`), `local` (= `udp`, `tcp`, `hosts`, `mdns`), `mdns`, `hosts`, `fakeip`, `unstable-ktls` |

## `requires`

- `router` — правила DNS компилирует роутер: `build_with_services` берёт из сервисов
  `ours_dns_types::rules::Compiler`, который публикует юнит `DnsRules` модуля `router`. Крейт от
  `ours-mod-router` не зависит — связь через сервис и общие типы `ours-dns-types`.
- `dial` — запросы к серверам идут через `Dialer` (`detour`, `netns`, bind); зависимость крейта.
- `tls` — DoT и DoH через `ours_tls_options::Tls`, DoQ и DoH3 через `ours_quic::tls::Factory`;
  оба проверяют серверы по хранилищу секции `certificate`.
- `cache` — `store_dns`, `store_rdrc`, `store_fakeip` пишутся в файл кеша, который модуль берёт через
  контракт (`ours_api::cache::of`); от `ours-mod-cache` крейт не зависит.

## `provides`

- `Provide::Dns(module::build_with_services)` — слот DNS ядра: объект `ours_api::Dns`
  (`lookup`, `exchange`, `fake_ip`, `reverse`, `set_real_answers`).
- `Provide::Section { key: "dns" }`, `Provide::Schema { name: "dns" }`.
- `Provide::Source { section: "dns", expand: syntax::listeners }` — сущности, которые секция
  означает помимо написанного: слушатели `dns.listen`, которые появляются как inbound'ы `direct`
  (`supplied == Some("dns")`) — поэтому DNS-сервер для клиентов не требует отдельного inbound-типа.
- `Provide::Unit(Ranges)` — публикует `ours_api::dns::FakeRanges`: диапазоны FakeIP каждой
  конфигурации, чтобы другие части отличали фейковые адреса от настоящих.
- `Provide::Point("dns_filter")` — точка фильтров клиентских запросов. Расширение — булев
  параметр upstream'ов и правил `to: {upstream: …}` с именем ключа (`skip_adblock` у
  `adblock`), значение — `ours_dns_types::filter::Skip`. Сам фильтр приходит сервисом
  `ours_dns_types::filter::Hook`.

### Хук фильтра

`ours_dns_types::filter` (`crates/dns-types/src/filter.rs`): `trait Filter { check, answered }`.
`Router::exchange` (только запросы клиентов, не `lookup` самого прокси) заводит на запрос
`Gate`: `check` вызывается один раз — в `Router::finish` перед `Client::exchange_noting`, то
есть после выбора upstream'а правилами и до кэша; ответ `check` отдаётся клиенту вместо
upstream'а, а метка fakeip к нему не применяется. Если ответ получен иначе (`evaluate`/`respond`,
гонка, legacy-режим), `check` вызывается после него и может его заменить. `answered` видит
итоговый ответ (может переписать — проверка CNAME), время, попадание в кэш (`exchange_noting`
ставит флаг), ошибку. Запросы к upstream'ам и по правилам из `DNSOptions::skip_filter` в
`check` не попадают, но приходят в `answered` с `skipped`. Фильтр берётся из сервисов в
`attach_services` при каждом reload.

Синтаксис: [`dns`](../../usage/config/dns/README.md).

## Зависимости

`ours-dns-types` (сообщения, опции, интерфейс правил), `ours-tls-options`,
`ours-http` (DoH), `ours-net-info`, `ours-net-sys`, `ours-bufpool`, `ours-api`,
`ours-codec`, `ours-journal` (кодек записей), `ours-json`; `ours-quic`, `ours-quinn-ext` (DoH3 на его HTTP/3), `ring`, `socket2`.

## Устройство

- `src/module.rs` — `Module` (реализует `ours_api::Dns`), `build*`, юнит `Ranges`, проверка
  bootstrap (сервер не может разрешаться через себя или отсутствующий сервер). Без серверов
  добавляется неявный `local`. Reload сохраняет неизменённые серверы с их сокетами, таблицу
  FakeIP и содержимое кеша.
- `src/router.rs` — DNS-роутер (`dns/router.go`). Текущий режим: `evaluate` спрашивает сервер и
  оставляет ответ для `match_response`/`respond`; правило `race` ждёт ответов, пока проход
  продолжается, побеждает первое решённое финальное правило. Устаревший legacy-режим: правило
  сопоставляется без адресных условий, ответ проверяется после. Режим выбирается по правилам и их
  rule-set'ам.
- `src/client.rs` — кеш (`dns/client.go`): TTL, один запрос на одинаковый вопрос одновременно,
  `optimistic` (устаревший ответ, пока идёт новый запрос), опции запроса из правил.
- `src/persist.rs` — что пишется в файл кеша (`store_dns`, `store_rdrc`).
- `src/transport.rs`, `src/transport/` — UDP/TCP (усечённый ответ повторяется по TCP), DoT
  (пул соединений с длиной), DoH (общий HTTP/1.1 и пуловый HTTP/2), DoQ/DoH3 (одно QUIC-соединение
  на сервер, запрос на поток, один повтор на новом соединении; DoH3 говорит как клиент quic-go, см.
  [отличия](../differences/dns.md#серверы)), `address.rs` — адреса серверов
  разрешаются только DNS экземпляра, никогда системным резолвером.
- `src/local.rs` — `local` (как Linux без systemd-resolved): `/etc/resolv.conf` с перечитыванием,
  перед ним `/etc/hosts` и `neighbor_domain`, link-local зоны — в mDNS. `src/mdns.rs`,
  `src/hosts.rs` — соответствующие серверы.
- `src/fakeip.rs` — таблица FakeIP в памяти; с `store_fakeip` журнал в кеше, старт с теми же
  диапазонами её восстанавливает. `src/fakeip_disabled.rs` — сборка без `fakeip`.
- `src/dialer.rs` — как запросы доходят до сервера: свои сокеты или outbound из `detour`.
- `src/syntax.rs`, `src/schema.rs` — секция `dns` в нативной записи и схема.

## Тесты

`modules/dns/dns/tests/`: `client.rs`, `client_cache.rs`, `transports.rs`, `encrypted.rs`,
`quic.rs`, `miekg.rs` (байты miekg/dns как у sing-box), `mutations.rs`; фаззинг — `fuzz/`;
примеры `examples/quic_endpoint.rs`, `examples/encrypted_endpoint.rs`. Живой DNS в конфигурации —
в тестах `router` (`dns_live.rs`, `dns_router.rs`, `dns_rules.rs`, `dns_fakeip_label.rs`).
