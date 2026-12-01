[English](../../../architecture/libs/README.md) | Русский

# Библиотеки `libs/`

Переиспользуемые части без знания о прокси-ядре: форматы, протоколы нижнего уровня, системные
вызовы. Каждая — крейт `ours-<имя>` в `libs/<имя>`.

## Правила слоя

- Библиотека не зависит ни от одного крейта workspace вне `libs/` — ни от `ours-api`, ни от
  модулей, ни от `crates/`. Проверяет `tests/layers.py` (см. [Слои](../layers.md),
  [Проверки](../testing.md)). Между собой библиотеки зависеть могут (`ours-codec` → `ours-json`,
  `ours-tls13` → `ours-ktls-sys`, `ours-quinn-ext` → `ours-h2`).
- Внешние зависимости — через `[workspace.dependencies]` корневого `Cargo.toml`.
- Всё, что зависит от модуля (например, от `ours-mod-tls`), живёт не здесь, а в
  [`crates/`](../crates/README.md).

## `unsafe`

В workspace `unsafe_code = "forbid"` (`[workspace.lints.rust]` корневого `Cargo.toml`); каждая
библиотека подключает его через `[lints] workspace = true`. Исключения —
[`ours-ktls-sys`](ktls-sys.md), [`ours-tun-sys`](tun-sys.md), [`ours-sys`](sys.md) и `ours-alloc`
(настройки jemalloc и `mallctl`): у них свои `[lints]` без `forbid`,
но с `unsafe_op_in_unsafe_fn = "deny"` и Clippy `undocumented_unsafe_blocks = "deny"`.

`ours-net-sys` **не** исключение: системные вызовы идут через безопасные обёртки `rustix` и
`socket2`, а немногие недостающие — через `ours-sys`; управляющие сообщения читаются и пишутся
безопасным кодом над байтами. Где новый API требует `unsafe`, оставлен старый безопасный: `watch.rs` регистрирует
inotify-fd через устаревший `AsyncFd::new` (`#[allow(deprecated)]`), а не через `unsafe`-замену
`register`. `ours-h2` и `ours-vlessenc` дополнительно
пишут `#![forbid(unsafe_code)]` в `lib.rs`.

## Список

| Библиотека | Назначение |
|---|---|
| [atomic64](atomic64.md) | 64-битный счётчик на любой цели, включая MIPS32 |
| [clock](clock.md) | время процесса: системные часы со смещением от `ntp` |
| [bufpool](bufpool.md) | буферы с запасом спереди и их пулы |
| [codec](codec.md) | декодирование/кодирование опций по правилам Go `encoding/json` |
| [codec-derive](codec-derive.md) | `#[derive(Options)]` для `ours-codec` |
| [dns-wire](dns-wire.md) | DNS-сообщения RFC 1035 |
| [h2](h2.md) | HTTP/2 для транспортов, без копий на пути данных |
| [http-client](http-client.md) | HTTP/1.1 и пул HTTP/2-соединений поверх своего потока |
| [journal](journal.md) | append-only журнал записей с CRC |
| [json](json.md) | JSON как его читает и пишет sing-box, с позициями |
| [ktls-sys](ktls-sys.md) | единственный `unsafe`: системные вызовы kTLS |
| [net-info](net-info.md) | сеть хоста: netlink, `INET_DIAG`, `/proc`, nftables, conntrack |
| [net-sys](net-sys.md) | сокеты Linux: tproxy, mark, splice, zerocopy, netns |
| [ntp-wire](ntp-wire.md) | SNTP-пакет, расчёт смещения часов |
| [quinn-ext](quinn-ext.md) | то, чего не хватает quinn для hysteria/hysteria2/tuic |
| [sniff](sniff.md) | определение протокола и домена по первым байтам |
| [srs](srs.md) | бинарный формат rule-set `.srs` и его матчеры |
| [sys](sys.md) | `unsafe`: опции сокета по номеру, `recvmsg`/`recvmmsg` с управляющими сообщениями, CPU-часы потока |
| [tls13](tls13.md) | свой TLS 1.3: uTLS-отпечатки, REALITY, kTLS, фрагментация |
| [tun-sys](tun-sys.md) | `unsafe`: ioctl TUN-устройства |
| [vlessenc](vlessenc.md) | шифрование VLESS (Xray): ML-KEM-768 + X25519 |
| [wire](wire.md) | sans-IO кодеки того, что прокси-протоколы пишут в сеть: бинарные раскладки адреса, UUID, varint |
| [wireguard](wireguard.md) | протокол WireGuard без ввода-вывода, offload'ы TUN |
| [yaml](yaml.md) | YAML 1.2 → дерево значений с позициями |

## Тесты и фаззинг

Юнит-тесты — в `src/`, интеграционные — в `tests/` каждой библиотеки; запускаются
`cargo test -p ours-<имя>` (через `tests/run.py`, см. [Проверки](../testing.md)).

Фаззинг — отдельные cargo-fuzz проекты со своим `[workspace]`, в основной workspace не
входят (члены workspace — только `libs/*`, а не `libs/*/fuzz`):

- `libs/h2/fuzz` — цели `hpack`, `frame`, `conn`;
- `libs/srs/fuzz` — цель `read`;
- `libs/tls13/fuzz` — `client_hello` (ClientHello, как его читает сервер REALITY) и
  `server_message` (сообщения сервера и распаковка сертификата на клиенте), через feature
  `fuzzing`;
- `libs/wire/fuzz` — `addr` (раскладки адреса во всех вариантах), `text` (`host:port`),
  `uuid`, `varint`;
- `libs/wireguard/fuzz` — `awg_classify` (разбор датаграмм AmneziaWG).

Запуск — из каталога библиотеки: `cargo +nightly fuzz run <цель>`. Те же свойства без фаззера
частично проверяют обычные тесты (например, `libs/srs/tests/mutations.rs`).

Корпус (`fuzz/corpus/`) и находки libFuzzer (`fuzz/artifacts/`) в git не хранятся: корпус
занимает тысячи файлов на цель и меняется с каждым прогоном, а покрытие с пустого корпуса
набирается за минуты. В git — `fuzz/regressions/<цель>/`: вводы, на которых цель когда-то падала,
после исправления. Найденный крэш копируется туда вместе с исправлением; проверка всех
сохранённых вводов без фаззинга:

```sh
cargo +nightly fuzz run conn fuzz/regressions/conn -- -runs=0
```
