[English](../../architecture/testing.md) | Русский

# Проверки

Что проверяет корректность ours, где это лежит и как запускать. Подробности — в
[`testing/`](testing/); с чего начать на своей машине — [Запуск тестов с нуля](testing/first-run.md).

| Уровень | Где | Подробно |
|---|---|---|
| Общий runner: лог в `/tmp`, краткая сводка | `tests/run.py` | [runner](testing/runner.md) |
| Юнит- и интеграционные тесты Rust | `src/`, `tests/` каждого крейта | [workspace](testing/workspace.md) |
| Clippy, слои, наборы features, сборка под MIPS (MIPS вручную) | `tests/layers.py`, `tests/features.py` | [workspace](testing/workspace.md) |
| Сквозные сценарии в Docker против эталона | `tests/e2e/` | [e2e](testing/e2e.md) |
| Совместимость на проводе с sing-box | `tests/interop/` | [interop](testing/interop.md) |
| Admin API и дашборд (Python и браузер) | `tests/dashboard/` | [dashboard](testing/dashboard.md) |
| Замеры и матрица совместимости ядер | `janeblower/benchlab` | [benchmarks](testing/benchmarks.md) |
| Зависимости: уязвимости (RustSec), лицензии, дубликаты, источники | `deny.toml`, `cargo deny check` | [ниже](#зависимости) |
| Фаззинг | крейт `fuzz/` рядом с проверяемым кодом | [Библиотеки](libs/README.md), [dns](modules/dns.md), [mux](modules/mux.md) |
| CI | `.github/workflows/ci.yml` | [ниже](#ci) |

## Окружение

- Toolchain закреплён в `rust-toolchain.toml` (1.100.0, Clippy, rustfmt, target
  `x86_64-unknown-linux-musl` для E2E). [Проверка MIPS](testing/workspace.md#сборка-под-mips) запускается вручную и требует nightly.
- `CARGO_TARGET_DIR` необязателен: без него сборка идёт в `target/` в корне репозитория. Если
  несколько рабочих деревьев делят один каталог сборки, экспортировать его до любой сборки: от
  него зависит, какой бинарь E2E смонтирует в контейнер и какой бинарь найдут тесты дашборда
  (`OURS_BINARY` по умолчанию — `$CARGO_TARGET_DIR/debug/ours`, без переменной —
  `target/debug/ours`).
- Тесты сокетов, netns и kTLS требуют прав и модулей ядра:
  `sudo modprobe -a nft_tproxy nf_tproxy_ipv4 nf_tproxy_ipv6 nft_fib_inet tls` (первые четыре
  `tests/e2e/run.sh` грузит сам; `tls` нужен kTLS-тестам `cargo test`, которые собираются только
  с `--features unstable-ktls`).

## Эталон

Функциональный эталон — sing-box **1.14.4** (образ `ghcr.io/sagernet/sing-box:v1.14.4` по
digest в `tests/e2e/Dockerfile`); расширения VLESS сверяются с Xray. Поведение, расходящееся
с эталоном намеренно, описывается в [differences](differences/README.md) и проверяется
отдельно.

## Порядок

1. Во время работы — тесты затронутого крейта (`cargo test -p <крейт> --test <цель>`) и
   относящиеся к задаче E2E-сценарии.
2. Когда поведение устоялось — один финальный набор: workspace-тесты, Clippy с `-D warnings`,
   `tests/layers.py`, `tests/features.py`, MIPS check; сценарии E2E на `ours` и на эталоне.
3. Изменению только документации сборка не нужна: запустить `npm ci && npm run build` в `docs/` —
   сборка падает на мёртвой ссылке — и прочитать diff.

Полный вывод инструментов — в лог-файл, в терминал — итог и путь к логу: для этого и
существует [runner](testing/runner.md).

## Зависимости

`deny.toml` в корне — политика для [cargo-deny](https://github.com/EmbarkStudios/cargo-deny):
известные уязвимости, заброшенные и отозванные (yanked) версии по базе RustSec — ошибка;
лицензии — только из списка разрешённых (GPL-3.0-or-later свой, остальные совместимые
разрешительные); дубликаты версий — предупреждение; источники — crates.io и форк quinn.
Исключения записываются в `deny.toml` с причиной рядом.

```sh
cargo install cargo-deny --locked
cargo deny check
```

База уязвимостей меняется без коммитов в репозиторий, поэтому эту проверку стоит запускать по
расписанию, а не только на изменения. Новая зависимость под лицензией не из списка — повод
решить, совместима ли она с GPL, и добавить её в `allow`; тексты лицензий для релиза собирает
`dist/third-party-licenses.py`.

## CI

`.github/workflows/ci.yml` запускается на push в `master`, на релизные теги `v*`, на pull request'ы и вручную
(`workflow_dispatch`). Он проверяет форматирование, собирает workspace, гоняет `cargo test --workspace`, Clippy,
`tests/layers.py`, `tests/tracked.py`, Python-тесты из `tests/` и тесты дашборда, каждую feature крейтов
(`tests/features.py --crates`) и, кроме pull request'ов, наборы features бинаря (`tests/features.py`),
собирает статический
musl-бинарь, проверяет сборку самой старой поддерживаемой версией Rust (`rust-version`) и кросс-сборку aarch64,
гоняет тесты на big-endian 32-битном PowerPC под qemu,
проверяет зависимости по `deny.toml`, фаззит и проходит E2E на `ours` и `sing-box`.

Pull request и push в `master` не фаззят: короткий прогон почти ничего не находит сверх того, что нашла
многочасовая кампания. Каждая цель fuzz-крейтов, чей код или зависимости внутри workspace затронуты
изменением (`tests/fuzz_affected.py`), один раз прогоняется на сохранённых вводах — прошлых падениях
(`fuzz/regressions/`) и ужатых корпусах кампаний (`fuzz/seeds/`); заодно цели не перестают собираться.
Изменение `Cargo.lock`, корневого `Cargo.toml`, toolchain'а или CI и ручной запуск берут все fuzz-крейты.
Релизный тег прогоняет все цели и затем фаззит каждую по 60 секунд, начиная с корпуса, оставленного прошлым
релизом (артефакт `fuzz-corpus` прогона релизного тега, хранится 90 дней; берутся только обычные файлы), и
оставляет свой. Искать баги — дело кампаний. Nightly
закреплён в `ci.yml` (`FUZZ_TOOLCHAIN`), чтобы кэш сторонних зависимостей с санитайзерами, который
сохраняют прогоны `master`, собравшие все fuzz-крейты, оставался годным.
