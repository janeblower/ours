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
| Доказательства окон от повторов (Lean 4) | `formal/lean/` | [lean](testing/lean.md) |
| Модели порядка событий (TLA+) | `formal/tla/` | [tla](testing/tla.md) |
| CI | `.github/workflows/ci.yml` | [ниже](#ci) |

## Окружение

- Toolchain закреплён в `rust-toolchain.toml` (1.101.0, Clippy, rustfmt, target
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
проверяет зависимости по `deny.toml`, фаззит, гоняет сценарии netns (`tests/e2e/netns/*.sh`) и netns-тесты в
user namespace, браузерные тесты дашборда и E2E на `ours` и `sing-box`. Релизный тег ещё гоняет `tests/interop`
против sing-box и Xray.

Pull request и push в `master` запускают только то, до чего доходит изменение (`tests/affected.py`, job
`changes`; push считается от последнего успешного прогона `master`):

| Что изменено | Что запускается |
|---|---|
| Тексты, сайт документации | форматирование и Python-тесты из `tests/` |
| `docs/usage`, README, `examples/` | то же и тесты примеров (`app/ours/tests/docs.rs`) |
| `app/ui/web`, `tests/dashboard` | те же быстрые проверки, сборка дашборда, его тесты и тесты `ours-ui` |
| Всё остальное | всё; E2E — только если изменение может дойти до бинаря или сценариев |

Метка `e2e` на pull request'е добавляет E2E; тег и ручной запуск берут всё. Новый путь запускает всё, пока
его не внесут в `tests/affected.py`.

Pull request и push в `master` не фаззят: короткий прогон почти ничего не находит сверх того, что нашла
многочасовая кампания. Каждая цель fuzz-крейтов, чей код или зависимости внутри workspace затронуты
изменением (`tests/fuzz_affected.py`), один раз прогоняется на сохранённых вводах — прошлых падениях
(`fuzz/regressions/`) и ужатых корпусах кампаний (`fuzz/seeds/`); заодно цели не перестают собираться.
Изменение `Cargo.lock`, корневого `Cargo.toml`, toolchain'а, CI или скриптов фаззинга и ручной запуск берут
все fuzz-крейты. Искать баги — дело кампаний: `.github/workflows/fuzz.yml` раз в неделю фаззит каждую цель по
десять минут в двадцать шардов поровну целей, начиная с корпуса, оставленного прошлыми прогонами (артефакты `fuzz-corpus-*`,
хранятся 30 дней; `tests/fuzz_corpus.sh` берёт для каждого fuzz-крейта новейший, только обычные файлы).
Упавшая цель не останавливает свой шард: job падает в конце и перечисляет все упавшие цели с
сохранёнными для них входами — в логе и в сводке запуска (`tests/fuzz_run.sh`).
Релизный тег прогоняет все цели и затем фаззит каждую по 60 секунд с корпуса последней кампании. Nightly
закреплён (`FUZZ_TOOLCHAIN`), чтобы
кэш сторонних зависимостей с санитайзерами, который один раз на `Cargo.lock` сохраняет прогон `master`,
собравший все fuzz-крейты, оставался годным.

`.github/workflows/coverage.yml` измеряет покрытие строк тестами `cargo test --workspace` через
`cargo llvm-cov` на push в `master`, который меняет код, и вручную. Процент попадает в `coverage.json` ветки
`badges`, из него рисуется значок в README. Фаззинг, сценарии netns и E2E не учитываются, порога нет.

Тот же workflow считает функции с unsafe-кодом (`tests/unsafe_functions.py`) и пишет результат в `unsafe.json`
той же ветки. Функция учитывается, если объявлена `unsafe` или содержит блок `unsafe`. Берётся только
собственный код бинарника: без тестов, целей фаззинга, примеров и build-скриптов, без `app/allocs` и
`crates/testkit` и без зависимостей, в которых есть свой unsafe-код.

`binary size` (`tests/size.py`) запускается на pull request'ах и вручную. Задание собирает профили full и router
и падает, если какой-то больше записанного в `tests/size.toml` сверх 3 % (full) или 2 % (router), но не менее
16 КиБ; об уменьшении только сообщает. Проверка не обязательная и вливанию не мешает: рост нужно объяснить в
описании pull request'а, а снимок обновить командой `python3 tests/size.py --update` или по сводке задания —
там таблица, новое содержимое файла и размер по крейтам.

`dependencies (cargo deny)` проверяет advisories на пушах, тегах и в PR, меняющих `Cargo.lock`; `deny.yml` —
раз в неделю, вместе со сборкой на новейшем stable Rust. Пока `rust-version` равна закреплённому toolchain'у,
задание `oldest supported Rust` ничего не собирает. Метка `e2e`, добавленная к PR позже, запускает только
`e2e.yml`.
