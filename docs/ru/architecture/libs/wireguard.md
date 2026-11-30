[English](../../../architecture/libs/wireguard.md) | Русский

# ours-wireguard

`libs/wireguard` — протокол WireGuard без ввода-вывода: то, что модуль
[`wireguard`](../modules/wireguard.md) крутит в своём пути данных. `#![forbid(unsafe_code)]`.

## Модули

| Файл | Что |
|---|---|
| `crypto.rs` | BLAKE2s (`HASH`, keyed `MAC`), HMAC-BLAKE2s и `KDF1..3`, ChaCha20-Poly1305 (`ring`), XChaCha20-Poly1305 для cookie, TAI64N с обнулёнными младшими 24 битами наносекунд, как у wireguard-go и ядра |
| `noise.rs` | Noise IKpsk2: `initiate`, `receive_initiation`, `respond`, `receive_response`; `StaticKeys`, `PeerKeys` (DH статических ключей считается один раз), `Session` |
| `cookie.rs` | MAC1/MAC2, `Checker` ответчика (секрет меняется раз в 2 минуты, cookie reply), `Jar` инициатора |
| `replay.rs` | окно счётчиков RFC 6479 на 8128 бит, как в wireguard-go |
| `session.rs` | `Keypair`: запечатать/открыть транспортное сообщение на месте, счётчик отправки (`reserve` — подряд для пачки), окно приёма |
| `allowed_ips.rs` | cryptokey routing: двоичное дерево префиксов по семействам, самый длинный префикс |
| `device.rs` | `Device`: пиры, таблица индексов, рукопожатия, ротация previous/current/next, роуминг, таймеры раздела 6 (`tick` → `Action`; `Timings` — их значения, у AmneziaWG 3 диапазоны), окно пира для дополнения AmneziaWG |
| `offload.rs` | заголовок virtio, `split` супер-пакета TSO/USO в сегменты с контрольными суммами, `Coalescer` — склейка TCP-сегментов в супер-пакет для записи в TUN |
| `ext.rs` | точки расширения `Wire` (вид на проводе) и `Negotiation` (согласование AEAD) с умолчаниями простого WireGuard |
| `ciphers.rs` | согласование транспортного AEAD (ChaCha20-Poly1305, AES-GCM-128, AES-GCM-256) как `Negotiation`, по схеме janeblower/amneziawg-go `feat/aes-gcm`; `aes_accelerated` и умолчание по нему |
| `awg.rs` | AmneziaWG 3.1 как `Wire`: `Params` (Jc/Jmin/Jmax, S1–S4, диапазоны H1–H4, I1–I5, ключ защиты заголовков, `content_padding_addition`, `random_trailers`, `disable_cookies`) с проверками amneziawg-go, `Signature` (теги I1–I5 и что из них не возьмёт модуль ядра) |
| `range.rs` | `Range` — число или диапазон `N-M` (таймеры, типы сообщений AmneziaWG), случайный поток ChaCha20 на поток исполнения для выбора из диапазонов и случайных байт на пакет |
| `keys.rs` | ключи в base64 |

## Features

`awg` (`awg.rs`) и `ciphers` (`ciphers.rs`), обе в `default`. Без них остаются `Plain` и
`Vanilla` из `ext.rs`; путь данных простого WireGuard от них не зависит. Зависимость в
workspace объявлена с `default-features = false`: включает их модуль `wireguard`.

## Конкурентность

`Device` разделяют шарды. Горячий путь без общей блокировки: текущая сессия пира —
`ArcSwapOption<Keypair>`, счётчик отправки — атомарный, окно приёма — свой мьютекс сессии
(один шард на пира), таймеры — атомарные отметки времени. Состояние рукопожатия — мьютекс пира.

## Зависимости

`ring`, `x25519-dalek`, `blake2`, `chacha20poly1305` (только XChaCha для cookie), `chacha20`
(защита заголовков и случайный поток AmneziaWG), `rand_core` + `getrandom`,
`zeroize`, `arc-swap`, `base64`.

## Тесты

`cargo test -p ours-wireguard`: рукопожатие и сессии в обе стороны, повтор initiation, cookie под
нагрузкой, ротация сессий без потерь, окно повторов, дерево префиксов, `split`/`Coalescer` с
проверкой контрольных сумм; AmneziaWG — датаграммы amneziawg-go с защитой заголовков, теги,
проверки, окно дополнения.
