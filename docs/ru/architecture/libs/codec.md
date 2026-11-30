[English](../../../architecture/libs/codec.md) | Русский

# ours-codec

`libs/codec` — декодирование и кодирование значений конфигурации: трейты, которые реализует
тип опций, их derive и общие типы значений (длительности, списки, адреса).

## Зачем отдельный кодек, а не serde

Опции протоколов совместимы с sing-box, поэтому декодирование повторяет Go `encoding/json` в
том виде, в каком его использует sing-box, вместе с особенностями: ключи без учёта регистра,
повторные ключи сливаются, `null` значит «оставить как есть». Контекст может потребовать точных
имён — так делает нативный YAML-загрузчик (`Cx::exact_names`, см.
[Конфигурация](../config/README.md)). Ошибка несёт путь (`Cx::path`) и смещение в исходном
тексте.

## API в общих чертах

- `Decode`/`Encode` — трейты значения; `decode_new`, `decode_array`.
- `Fields`, `FieldTable`, `FieldEntry` — таблица полей структуры (имя JSON, флаги
  `flatten`/`skip`/`always`); `decode_struct`/`encode_struct` работают по ней.
  Таблицу строит `#[derive(Options)]` из [`ours-codec-derive`](codec-derive.md), реэкспорт —
  `ours_codec::Options`.
- `References`, `Reference`, `RefKind`, `RefTarget` — поля, которые ссылаются на теги других
  компонентов (`reference = "kind"`); по ним ядро строит граф зависимостей.
- `Error`, `Result`, `Cx` — ошибка и контекст декодирования.
- `typed` — объекты с полем `type` (inbounds, outbounds, DNS-серверы, действия правил):
  двухпроходное декодирование sing-box (`badjson.UnmarshallExcluded`).
- `goany` — что делает с JSON-значением круг «Go `any` → JSON» (числа становятся float64 и т.п.):
  `round_trip`, `badjson`, `merge`.
- `strconv::parse_uint` — разбор чисел как Go `strconv`.
- `types` — Rust-типы для типов значений sing-box (таблица соответствия в
  `libs/codec/src/types/mod.rs`): `Duration`, `Listable<T>`, `IpAddr`/`IpPrefix`/`Addr`/
  `Prefixable`, `ByteSlice`, `RawJson`/`AnyValue`, `TypedMap`, `User`, `HttpHeader`,
  форматы размеров (`byteformats`).
- `section(text, key)` — декодировать одну секцию JSON-документа (используют тесты).

## Кто использует

`ours-api` (типы опций контракта), `ours-kernel`, `ours-native-config`, `ours-dns-types`, `ours-http`,
`ours-relay`, `ours-quic`, бинарник и практически все модули — каждый тип опций модуля выводит
`Options`.

## Особенности

- Зависит только от `ours-json` и `ours-codec-derive`.
- `pub mod __private` — реэкспорты для кода, который генерирует derive; не для прямого
  использования.

## Тесты

Юнит-тесты в `src/` и `libs/codec/tests/framework.rs` — поведение декодирования, сверенное
с sing-box 1.14.4 (регистр ключей, `flatten`, `null`, ошибки).
