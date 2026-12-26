[English](../../../architecture/testing/first-run.md) | Русский

# Запуск тестов с нуля

Как проверить изменение на своей машине, начиная с чистого клона: что поставить, что запускать
обязательно, где нужны root, модули ядра и Docker, что можно пропустить. Подробности каждого
уровня — в [Проверках](../testing.md).

## Что нужно

- Linux на x86_64: ours собирается только под Linux.
- [rustup](https://rustup.rs), компилятор C (`gcc` или `clang`) и `make`. Версия Rust и цель
  `x86_64-unknown-linux-musl` закреплены в `rust-toolchain.toml`, rustup ставит их сам.
- [Bun](https://bun.sh) 1.5.0 или новее: cargo собирает им дашборд.
- Python 3.11 или новее: `tests/run.py` и остальные скрипты используют только стандартную
  библиотеку.
- Для E2E — Docker с плагином `docker compose`, `sudo` для `modprobe` и `musl-gcc` (пакет
  `musl-tools` в Debian и Ubuntu).

`CARGO_TARGET_DIR` задавать не нужно: без неё всё собирается в `target/` клона.

## Обязательный набор

Без root и Docker, из корня репозитория:

```sh
python3 tests/run.py -- cargo test --workspace
python3 tests/run.py -- cargo clippy --workspace --all-targets -- -D warnings
python3 tests/layers.py
```

`tests/run.py` пишет полный вывод в `/tmp/ours-check-*.log`, а в терминал — итог
(`passed/failed/ignored`) и путь к логу; см. [runner](runner.md). Первый `cargo test --workspace`
с чистого клона идёт несколько минут, а `target/` вместе с E2E вырастает больше 10 ГБ; во время работы достаточно тестов затронутого крейта: `python3 tests/run.py -- cargo test -p <крейт>`.

Дерево отформатировано rustfmt с настройками по умолчанию: перед коммитом — `cargo fmt --all`;
CI проверяет это `cargo fmt --all -- --check`.

## Root и модули ядра

`cargo test` сам root не требует. Что зависит от окружения:

| Что | Без него | Как включить |
|---|---|---|
| Тесты kTLS (`modules/system/tls`, `vless`) | пропускаются сами, с сообщением ``skipping: `ktls` is unavailable``; с `OURS_EXPECT=ktls` вместо этого падают | `sudo modprobe tls` |
| Rust-тесты `netns` (auto-nft и TUN) | помечены как `ignored` | отдельный netns, `OURS_NETNS_TESTS=1` и `--ignored --test-threads 1`, см. [команду запуска](workspace.md#тесты-netns) |
| `#[ignore]`: сеть, смена ключей kTLS, замеры | не запускаются | `-- --ignored` |
| `tests/e2e/netns/*.sh` (tun, wireguard, inbound, auto-nft) | — | непривилегированные user namespaces; на Ubuntu 24.04 — `sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0` |

Для обычного прогона workspace нужен IPv6 loopback (`::1`): несколько тестов открывают на нём сокеты.

## E2E в Docker

```sh
tests/e2e/run.sh socks                 # один сценарий
tests/e2e/run.sh                       # все
PROXY=sing-box tests/e2e/run.sh socks  # тот же сценарий на эталоне
```

- По умолчанию проверяется ours: скрипт собирает musl-бинарь и монтирует его в контейнер.
  `PROXY=sing-box` запускает те же проверки на эталоне: проверка, которая падает и там, неверна.
- Скрипт грузит модули `nft_tproxy nf_tproxy_ipv4 nf_tproxy_ipv6 nft_fib_inet`, если их нет, и
  для этого спрашивает `sudo`. Без `sudo` их можно загрузить заранее.
- Первый запуск собирает образы (Alpine, sing-box из официального образа по digest, Xray по
  sha256) — нужен интернет. Один сценарий идёт 10–20 секунд, все — порядка десяти минут.
- Прогоны `ours` и `sing-box` — последовательно: проекты compose делят подсети.

Подробно — [E2E](e2e.md).

## Что можно пропустить

Для обычного изменения не нужны:

- `tests/features.py` — сборки каждой feature бинарника (нужен `cargo-hack`); нужен, если
  менялись `[features]` или условная компиляция;
- проверка под MIPS (nightly и clang) — если не трогались атомики, `usize` и `libc`;
- интероп `tests/interop/` — бинарники sing-box и Xray передаются вручную; нужен при правках
  протокола на проводе;
- браузерные тесты дашборда (`.mjs`, нужен Chromium) и замеры benchlab (`janeblower/benchlab`);
- фаззинг (`cargo +nightly fuzz`).

Тесты дашборда на Python быстрые и без браузера, их стоит запускать при правках
`app/ui` и admin API:

```sh
python3 tests/run.py -- cargo build -p ours
python3 tests/run.py -- python3 tests/dashboard/test_admin.py
python3 tests/run.py -- python3 tests/dashboard/test_demo.py
```

## CI

`.github/workflows/ci.yml` запускается на push в `master`, на теги и на pull request'ы: обязательный
набор, rustfmt, тесты дашборда, сборка musl, кросс-сборки, cargo-deny, повтор fuzz-целей и E2E. Для
изменения идёт только то, до чего оно доходит по `tests/affected.py`: текст или JS и CSS дашборда не
запускают всё. Метка `e2e` на pull request'е добавляет E2E. Подробно — в [Проверках](../testing.md#ci).
