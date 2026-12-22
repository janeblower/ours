[English](../../../architecture/testing/workspace.md) | Русский

# Workspace: тесты, Clippy, слои, features, MIPS

Все команды — из корня репозитория, через [runner](runner.md); `CARGO_TARGET_DIR`, если он
задан, — экспортированным (см. [окружение](../testing.md#окружение)).

## Тесты Rust

```sh
python3 tests/run.py -- cargo test -p <крейт> [--test <цель>]   # во время работы
python3 tests/run.py -- cargo test --workspace                   # финальный прогон
```

- Юнит-тесты — `#[cfg(test)] mod tests` в `src/`; интеграционные — `tests/*.rs` крейта.
  Крейт, где таких файлов больше одного, собирает их в один бинарь `integration`: `autotests = false`,
  а `tests/main.rs` объявляет каждый файл модулем (каждый бинарь линкует весь граф крейта). Новый
  файл подключается строкой `mod` там же, его `required-features` — `#[cfg]` на этой строке; один
  файл тестов запускается как `cargo test -p <крейт> --test integration <файл>::`.
  Тесты модулей поднимают настоящий экземпляр ядра со своим списком модулей
  (`ours_testkit::config`, `ours_kernel::Instance`) — см. [testkit](../crates/testkit.md).
- Тестовые данные (сертификаты, `.srs`, фикстуры подписок) — в `tests/data/` крейта, путь
  через `env!("CARGO_MANIFEST_DIR")`. Общий `target/` запекает этот путь в тестовый бинарь:
  после удаления рабочего дерева его артефакты нужно чистить (`cargo clean -p <крейт>`).
- `#[ignore]` с причиной — тесты, которым нужна сеть (`crates/http/tests/network.rs`), модуль
  ядра `tls` и смена ключей kTLS (`modules/system/tls/tests`, `modules/protocols/vless`,
  `modules/protocols/http`), и замеры стоимости (`bench_cost.rs` в `libs/net-info` и
  `modules/routing/router`). Запуск — `-- --ignored` (и `--exact <имя>` для одного).
- Тесты `netns` в auto-nft и TUN помечены как `ignored`; см. [тесты netns](#тесты-netns).
- Cargo объединяет features всех членов workspace, поэтому `cargo test --workspace` проверяет
  их объединение; отдельные сочетания — `tests/features.py`.
- Тесты бинарника (`app/ours/src/modules.rs`) сверяют `LIST` с модулями workspace и
  `requires` с зависимостями крейтов — см. [how-to: модуль](../how-to/module.md).
  Интеграционные тесты `app/ours/tests/` запускают собранный бинарник, например:
  `check.rs` (`check` не трогает кэш, проверяет `log.level`), `handover.rs` (два reload подряд
  передают слушающие сокеты), `mixed.rs` (SOCKS и HTTP на одном порту), `users.rs` (смена
  пользователей без пересборки входа), `docs.rs` (каждая полная конфигурация из `docs/usage` и
  `examples/` проходит `check`).

### Тесты netns

`crates/auto-nft/tests/netns.rs` и `modules/protocols/tun/tests/netns.rs` меняют netfilter, интерфейсы и
маршруты, поэтому идут только в собственном network namespace, последовательно и с `OURS_NETNS_TESTS=1`:

```sh
cargo test -p ours-auto-nft --test netns --no-run     # или -p ours-mod-tun
unshare -rn sh -c 'ip link set lo up && OURS_NETNS_TESTS=1 "$1" --ignored --test-threads 1' sh /path/to/test-binary
```

Подставьте путь к исполняемому файлу из вывода Cargo.

## Clippy

```sh
python3 tests/run.py -- cargo clippy --workspace --all-targets -- -D warnings
```

Уровень `clippy::all = warn` задан в `[workspace.lints.clippy]`; `-D warnings` делает
предупреждения ошибкой. Workspace запрещает `unsafe_code`; крейты, которым он нужен (`ours-alloc`,
`ours-sys`, `ours-ktls-sys`, `ours-tun-sys` и инструмент `allocs`), разрешают его и требуют комментарий
`// SAFETY:` у каждого блока `unsafe` (`undocumented_unsafe_blocks = "deny"`).

## Слои: `tests/layers.py`

```sh
python3 tests/layers.py
```

По `cargo metadata --no-deps` проверяет (подробно — [Слои](../layers.md)):

- библиотеки `libs/` не зависят ни от одного крейта workspace вне `libs/` (включая dev);
- `ours-api` зависит только от `libs/` и внешних `arc-swap`, `tokio`, `tracing`;
- `ours-kernel` — только от `ours-api`, `ours-config`, `ours-runtime` и `libs/`; `ours-runtime` — только от `ours-api` и `libs/`;
- от `ours-kernel` зависят (обычной зависимостью) только крейты `app/`;
- модули — ровно крейты `ours-mod-*` под `modules/`;
- `ours-config` зависит только от `ours-api` и `libs/`, а `ours-api` от него не зависит;
- `ours-config` берут модули, `app/`, `ours-kernel`, `ours-native-config` и общие крейты из списка `CONFIG_READERS` (список может только сокращаться);
- крейта `ours-singbox-convert` (модель конфигурации sing-box) нет.

Нарушения — в stderr `layer violation: …`, код 1.

## Лишнее в индексе: `tests/tracked.py`

```sh
python3 tests/tracked.py
```

Падает, если git отслеживает то, что `.gitignore` держит вне индекса: `__pycache__/`, `*.pyc`,
логи, `target/`, локальные настройки ассистентов (`CLAUDE.md`, `.claude/`). Ловит `git add -f` и
клон, где правила игнорирования потерялись. Нарушения — в stderr `tracked but should not be: …`,
код 1.

## Наборы features: `tests/features.py`

```sh
python3 tests/run.py -- python3 tests/features.py [--clippy]
```

1. `cargo hack check -p ours --each-feature` (нужен `cargo-hack`) — каждая feature
   бинарника отдельно.
2. Минимальная сборка (`--no-default-features`) не должна тянуть `rustls`, `ring`, `quinn`,
   `h3`, `h3-quinn`, `tokio-rustls`, `ours-mod-dns`, `ours-mod-router`, `ours-mod-group`, `ours-srs`.
3. Для каждой feature из `default` — сборка `default` без неё («default minus one»).

CI запускает его (без `--clippy`) на push в `master`, на тегах и вручную, но не на pull request'е:
это около 160 проверок. С `--clippy` вместо `check` — `clippy -- -D warnings` в каждом сочетании. Неверные
`[features]` (модуль без требуемого) ловятся на компиляции благодаря `const assert` в
`app/ours/src/modules.rs`.

## Сборка под MIPS

Цель — роутеры на MT7621 (`mipsel`, 32 бита, без 64-битных атомиков). Проверка — `cargo check`
бинарника под эту цель:

```sh
CC_mipsel_unknown_linux_musl=clang CFLAGS_mipsel_unknown_linux_musl=--target=mipsel-linux-musl \
  cargo +nightly check -Z build-std=std,panic_abort --target mipsel-unknown-linux-musl -p ours
```

- `mipsel-unknown-linux-musl` — tier 3, готовой std нет: отсюда nightly и `-Z build-std`.
- `CC_…`/`CFLAGS_…` — C-код зависимостей (криптография) собирается clang'ом под эту цель.
- Ловит то, чего не видно на x86_64: 64-битные атомики (используйте
  [`ours-atomic64`](../libs/atomic64.md)), `usize` в 32 бита, различия `libc` на musl/MIPS.
