[English](../../../architecture/libs/vlessenc.md) | Русский

# ours-vlessenc

`libs/vlessenc` — шифрование VLESS Xray (`encryption`/`decryption`): forward secrecy на
ML-KEM-768 + X25519.

## API

- `Client::new(text)` / `with_cipher(text, aes)` — разбор строки `encryption` клиента
  (`None` для `none`); `connect(io)` — рукопожатие и зашифрованный поток.
- `Server::new(text)`, `validate(text)` — строка `decryption` сервера; `reload(text)` —
  заменить ключи работающего сервера (через `arc-swap`); `accept(io)`.
- `Encrypted` — зашифрованный поток: `take_pending`, `can_splice`, `poll_raw_*` — доступ к
  нижнему потоку, когда протокол (Vision) переходит в прямой режим.

## Устройство

Закрытые модули:

- `config` — режимы, padding, разбор/генерация ключей (`Config`, `Mode`, `Padding`).
- `crypto` — AES-CTR/AEAD-обёртки; `kdf` — derive-key BLAKE3 с произвольными байтами контекста
  (Xray использует не-UTF-8 контекст, а API upstream-крейта `blake3` принимает только UTF-8;
  сам хэш ключевого материала — в upstream-крейте).

## Кто использует

`ours-mod-vless` (feature `vlessenc`; бинарник — фича `vlessenc`).

## Особенности

- `#![forbid(unsafe_code)]` в `lib.rs`.
- Секреты обнуляются (`zeroize`).
- Зависимости: `ml-kem`, `x25519-dalek`, `blake3`, `ring`, `aes`, `ctr`, `rand_core` + `getrandom`,
  `base64`, `arc-swap`, `tokio`, `ours-bufpool`.

## Тесты

Юнит-тесты в `src/`; совместимость с Xray — benchlab (`--mode compat`, кейс
`vless.tcp.none.vlessenc`), см. [Бенчмарки](../testing/benchmarks.md).
