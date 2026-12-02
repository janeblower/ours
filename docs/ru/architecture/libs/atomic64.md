[English](../../../architecture/libs/atomic64.md) | Русский

# ours-atomic64

`libs/atomic64` — 64-битный счётчик на любой цели.

## Зачем

32-битный MIPS (MT7621, `mipsel-unknown-linux-musl`) не имеет 64-битных атомиков, а счётчики
байт и соединений должны быть 64-битными. Крейт даёт один тип `AtomicU64`:

- где `target_has_atomic = "64"` — это `std::sync::atomic::AtomicU64` (реэкспорт);
- иначе — запасная реализация на блокировке с тем же подмножеством API: `new` (`const fn`),
  `load`, `store`, `fetch_add`, `swap`, `compare_exchange`.

Код, который пишет `ours_atomic64::AtomicU64`, собирается и на x86_64, и на MIPS без `cfg`.

## Кто использует

Все счётчики байт и соединений: `ours-tracker` (счётчики соединений), `ours-metrics`,
`ours-clock` (смещение), `ours-runtime`, `ours-quinn-ext` (скорость Brutal), `ours-wireguard` и
модули `group` (результаты проб), `router`, `adblock`, `tun`, `wireguard`.

## Особенности

- Зависимостей нет.
- Запасная ветка проверяется только сборкой под MIPS (см. [Проверки](../testing.md), MIPS check):
  на x86_64 она не компилируется.

## Тесты

Один юнит-тест в `src/lib.rs`, `matches_std_semantics`. Запасную реализацию он проверяет только
на целях без 64-битных атомиков; на остальных — тип из std.
