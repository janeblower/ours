[English](../../../architecture/modules/block.md) | Русский

# `block`

Outbound `block`: любое соединение к нему сразу падает с `ConnectionRefused` («blocked»), TCP и UDP.

| | |
|---|---|
| Крейт | `ours-mod-block`, `modules/protocols/block` |
| Feature бинарника | `block` |
| Features крейта | нет |

## `requires`

Ничего: outbound ничего не открывает.

## `provides`

- `Provide::Outbound { key: "block" }` — декодер `ours_config::dialer::<StubOptions>`, без
  опций.

Ни `Blocks`, ни `Schema` модуль не объявляет: в нативной конфигурации outbound `block` не пишут.
Его создаёт загрузчик (`crates/native-config/src/rules.rs`, синтетическая сущность) для правила с
`to: block`. Поэтому тест бинарника `omitted_outbound_is_refused_with_the_available_types`
пропускает `block`.

Синтаксис: [`block`](../../usage/protocols/block.md).

## Зависимости

Только `ours-api`.

## Устройство

`src/lib.rs`: `BlockOutbound` (`connect_stream`/`connect_packet` возвращают ошибку), `build`,
`MODULE`.

## Тесты

Отдельных нет; поведение проверяется через правила с `to: block` в тестах загрузчика.
