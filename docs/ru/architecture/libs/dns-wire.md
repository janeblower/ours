[English](../../../architecture/libs/dns-wire.md) | Русский

# ours-dns-wire

`libs/dns-wire` — DNS-сообщения (RFC 1035): чтение и запись.

## Устройство

- Чтение разворачивает сжатые имена, в том числе внутри данных записей, поэтому запись можно
  хранить, сравнивать и писать заново отдельно от сообщения.
- Запись сжимает имена там, где RFC 1035 позволяет читателю этого ожидать, — как miekg/dns.
- Типы: `Name` (`parse`, `wire`, `labels`, `domain`, `eq_ignore_case`, `root`), `Question`,
  записи и сообщение; константы `TYPE_*` (A, AAAA, CNAME, SOA, PTR, MX, TXT, OPT, SVCB,
  HTTPS…), `CLASS_INET`, `RCODE_*`, EDNS-опции `OPTION_CLIENT_SUBNET`, `OPTION_PADDING`;
  ошибка `Error`.

## Кто использует

`ours-dns-types` (`crates/dns-types`), который реэкспортирует её как `ours_dns_types::message`, и
инструмент `allocs`. Через `ours-dns-types` — `ours-mod-dns`, `ours-mod-adblock` и `ours-mod-router`.

## Особенности

- Зависимостей нет.
- Разбор записей по типам для конфигурации (`DNSRecordOptions`, формат zone-файла) живёт не
  здесь, а в `crates/dns-types/src/options/record.rs`.

## Тесты

Юнит-тесты в `src/lib.rs`, `tests/compress.rs`; цели фаззинга в `fuzz/` (`name`, `compress`,
`message`, `record`).
