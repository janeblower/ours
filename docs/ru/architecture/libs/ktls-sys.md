[English](../../../architecture/libs/ktls-sys.md) | Русский

# ours-ktls-sys

`libs/ktls-sys` — крейт workspace с `unsafe`: системные вызовы kernel TLS, которых
нет в `rustix` и `socket2`.

## Что делает

- `set_keys` — передать ядру ключи TLS 1.3 (`kernel_tx`/`kernel_rx`) для шифра `Cipher`.
- `send_record` — отправить запись типа, отличного от application data (alert, handshake —
  например, `KeyUpdate`), через `sendmsg` с управляющим сообщением `TLS_SET_RECORD_TYPE`.
- `attach` — подключить к TCP-сокету ULP `tls`, до ключей.
- `recv_record` — принять одну расшифрованную запись и её тип из управляющего сообщения
  `TLS_GET_RECORD_TYPE`; запись, которая не расшифровалась (`EBADMSG`), — `InvalidData`.
- `supports_key_update` — принимает ли ядро новые ключи на живом соединении: Linux 6.14
  или новее, версия берётся из `uname`.

Всё остальное (splice, чтение записей до передачи ядру) делает [`ours-tls13`](tls13.md).

## Почему отдельный крейт

В workspace `unsafe` запрещён. `attach` и `set_keys` он нужен (`setsockopt` со значением, которое не
`int`), поэтому они живут в этом маленьком крейте со своими `[lints]`; см.
[`unsafe`](README.md#unsafe). `send_record` и `recv_record` — безопасный код над `sendmsg` из
`socket2`, `recvmsg` из [`ours-sys`](sys.md) и его `cmsg`.

## Кто использует

`ours-tls13` (feature `unstable-ktls`, необязательная зависимость). Как dev-зависимость — тесты
`ours-mod-tls` и `ours-mod-vless`.

## Особенности

- Зависимости: `libc`, `ours-sys`, `socket2` и `rustix` (для `uname`).
- Работает только на Linux; когда kTLS недоступен, решение остаться в пользовательском TLS
  принимает `ours-tls13`, а не этот крейт.

## Тесты

Своих нет; kTLS проверяют `modules/system/tls/tests/ktls.rs` и тесты VLESS/HTTP, частично
`#[ignore]` (нужны модуль `tls` и ядро со сменой ключей).
