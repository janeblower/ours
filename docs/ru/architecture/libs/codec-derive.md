[English](../../../architecture/libs/codec-derive.md) | Русский

# ours-codec-derive

`libs/codec-derive` — proc-macro `#[derive(Options)]` для структур опций
[`ours-codec`](codec.md). Используется только через реэкспорт `ours_codec::Options`.

## Что генерирует

Для структуры — `Fields` (таблицу полей), `Decode`, `Encode` и `References`.

Атрибуты структуры, `#[config(...)]`:

- `no_decode` / `no_encode` — `Decode`/`Encode` пишутся руками; таблица полей всё равно
  генерируется, и ручной код вызывает `decode_struct`/`encode_struct`.

Атрибуты поля, `#[config(...)]`:

- `rename = "name"` — имя в JSON, если оно не совпадает с именем поля;
- `flatten` — встроенная структура Go: её поля поднимаются в эту;
- `skip` — поле с тегом Go `json:"-"`;
- `always` — поле без `omitempty`;
- `reference = "kind"` — поле с тегами других компонентов, как Go-тег `reference:"kind"`.

Сгенерированная `References` обходит все поля, включая `skip`.

## Пример

`modules/protocols/socks/src/options.rs`:

```rust
#[derive(Options, Clone, Debug, Default, PartialEq)]
pub struct SOCKSOutboundOptions {
    #[config(flatten)]
    pub dialer: DialerOptions,
    #[config(flatten)]
    pub server: ServerOptions,
    pub version: String,
    // ...
}
```

## Особенности

- Зависимости — `proc-macro2`, `quote`, `syn`.
- Таблица полей нужна не только кодеку: JSON Schema нативного формата берёт члены блоков из неё
  (`ours_config::schema::fields_of`, `crates/native-config/src/schema.rs`).

## Тесты

Своих нет; derive проверяется тестами `ours-codec` (`libs/codec/tests/framework.rs`) и всеми
крейтами, которые его используют.
