[English](../../../architecture/crates/dns-types.md) | Русский

# ours-dns-types

`crates/dns-types` — DNS-значения и интерфейс правил, общие для роутера и необязательного
резолвера.

## Зачем отдельный крейт

Роутер (`ours-mod-router`) собирается без DNS-модуля (`ours-mod-dns` — фича `dns`), но всё равно
должен понимать DNS-правила, действия и сообщения (hijack, sniff DNS, `resolve`). Общее
вынесено сюда, чтобы ни один модуль не зависел от другого ради типов.

## Состав

- `message` — реэкспорт [`ours-dns-wire`](../libs/dns-wire.md).
- `options` — секция `dns` в декодированном виде: `DNSOptions`, серверы
  (`DNSServerOptions`, варианты транспортов), правила (`DNSRule`, `DefaultDNSRule`,
  `LogicalDNSRule`), действия (`DNSRuleAction`…), `DNSRCode`.
  `options/record.rs` (фича `records`, для журнала DNS) — нужная часть miekg/dns v1.1.72:
  `UnpackRR` и `RR.String()`.
- `rules` — что DNS-правила значат для DNS-роутера: роутер обходит их как sing-box 1.14.4
  (`dns/router.go`), а сами условия матчатся в другом месте за трейтом `Rules`;
  `Compiler`/`Compile`, `Action`, `RouteOptions`, `LookupOptions`, `Query`.
- `client` — опции запроса, кодирование client subnet (`Subnet`), форматирование записей и
  rcode — независимо от DNS-клиента.
- `response` — придуманные ответы (`FixedResponse*` из `dns/client.go`): `status`, `addresses`.
- `filter` — что модуль, фильтрующий запросы (adblock), даёт DNS-роутеру: `Filter`, опубликованный
  как сервис `Hook`, и опции в точке `POINT` (`dns_filter`).

## Кто использует

`ours-mod-dns`, `ours-mod-router`, `ours-mod-adblock`. В dev-зависимостях — `ours-kernel`, `ours-native-config`,
`ours-mod-rule-process`, `ui`.

## Особенности

Зависит от `ours-api`, `ours-config`, `ours-route-api`, `ours-codec`, `ours-json`, `ours-clock`,
`ours-dns-wire`, `ours-tls-options`.

## Тесты

Юнит-тесты в `src/`; `crates/dns-types/tests/records.rs` — текст записей каждого типа против
miekg/dns (`tests/data/miekg.txt`).
