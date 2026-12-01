[English](../../../architecture/libs/ktls-sys.md) | Русский

# ours-ktls-sys

`libs/ktls-sys` — единственный крейт workspace с `unsafe`: системные вызовы kernel TLS, которых
нет в `rustix`.

## Что делает

- `set_keys` — передать ядру ключи TLS 1.3 (`kernel_tx`/`kernel_rx`) для шифра `Cipher`.
- `send_record` — отправить запись типа, отличного от application data (alert, handshake —
  например, `KeyUpdate`), через `sendmsg` с управляющим сообщением `TLS_SET_RECORD_TYPE`.
- `attach` — подключить к TCP-сокету ULP `tls`, до ключей.
- `recv_record` — принять одну расшифрованную запись и её тип из управляющего сообщения
  `TLS_GET_RECORD_TYPE`; запись, которая не расшифровалась (`EBADMSG`), — `InvalidData`.
- `supports_key_update` — может ли ядро принять новые ключи: решает его собственное
  представление о версии TLS (смена ключей в kTLS есть с Linux 6.14).

Всё остальное (splice, чтение записей до передачи ядру) делает [`ours-tls13`](tls13.md).

## Почему отдельный крейт

В workspace `unsafe_code = "forbid"`. Вызов, без которого нельзя, вынесен в самый маленький
крейт, а у крейта — свои `[lints]` вместо `workspace = true`:

```toml
[lints.rust]
unsafe_op_in_unsafe_fn = "deny"

[lints.clippy]
all = { level = "warn", priority = -1 }
undocumented_unsafe_blocks = "deny"
```

Каждый `unsafe`-блок обязан иметь комментарий `// SAFETY:`.

## Кто использует

`ours-tls13` (feature `ktls`, необязательная зависимость). Как dev-зависимость — тесты
`ours-mod-tls` и `ours-mod-vless`.

## Особенности

- Единственная зависимость — `libc`.
- Версию ядра для `supports_key_update` берёт из `uname`.
- Работает только на Linux; когда kTLS недоступен, решение остаться в пользовательском TLS
  принимает `ours-tls13`, а не этот крейт.

## Тесты

Своих нет; kTLS проверяют `modules/system/tls/tests/ktls.rs` и тесты VLESS/HTTP, частично
`#[ignore]` (нужны модуль `tls` и ядро со сменой ключей).
