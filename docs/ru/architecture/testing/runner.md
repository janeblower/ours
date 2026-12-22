[English](../../../architecture/testing/runner.md) | Русский

# Runner `tests/run.py`

Обёртка для любой проверки: полный stdout/stderr — в лог, в терминал — короткая сводка.
Только стандартная библиотека Python.

```sh
python3 tests/run.py [--verbose] [--log /path/new.log] -- <команда> [аргументы...]
```

## Что делает

- Запускает команду в новой группе процессов, пишет её вывод в лог: по умолчанию новый
  `/tmp/ours-check-*.log`, с `--log` — указанный файл (существующий не перезаписывается,
  открывается с `xb`). `--verbose` дополнительно стримит вывод в терминал.
- Печатает `RUN <команда>` и путь к логу, по завершении — `PASS`/`FAIL`, код выхода и время, и
  счётчики, разобранные из лога:
  - Cargo: строки `test result: … N passed; M failed; K ignored;` по всем suite;
  - E2E: строки `  ok`, `  FAIL`, `  skip` (маркеры `expect`/`expect_log` из
    `tests/e2e/run.sh`).
  Если ничего не распознано — так и пишет (`No recognized test summary.`), числа не выдумывает.
- При ошибке без `--verbose` — до 40 строк диагностики: до 10 упавших тестов и окрестности
  строк `panicked at`, `error[`/`error:`, `FAIL`, `ERROR:`; если их нет — хвост лога.
- `FAIL`, если ненулевой код **или** есть упавшие тесты: успешный suite не скрывает
  последующую ошибку сборки или стенда. Код выхода команды сохраняется; сигнал — `128+N`.
- `SIGINT`/`SIGTERM` пересылаются всей группе дочерних процессов.
- В окружение ставит `OURS_TEST_REPORT_ACTIVE=1` (по нему `tests/e2e/run.sh` понимает, что уже
  внутри runner, и не входит в него второй раз) и `CARGO_TERM_COLOR=never` по умолчанию.
- После каждой команды `cargo` (если не прервана) чистит `<target>/*/build/<pkg>/`, оставляя по 8
  новейших хеш-каталогов на пакет и все собранные за последние сутки: пересобранные тестовые бинари получают новый хеш, а старые
  копятся в общем `target/`. Профиль с занятым `.cargo-lock` (идёт сборка) пропускается.
  `OURS_SWEEP=0` отключает.

## Примеры

```sh
python3 tests/run.py -- cargo test -p ours-mod-socks --test integration
python3 tests/run.py -- cargo clippy --workspace --all-targets -- -D warnings
python3 tests/run.py --verbose -- cargo test -p ours-json
python3 tests/run.py -- python3 tests/dashboard/test_admin.py
```

`tests/e2e/run.sh` подключает runner сам — оборачивать его не нужно.

## Правила для новых тестов

- Успешный тест молчит; итог сообщает framework (Cargo, `expect` в E2E).
- Ошибка называет ожидаемое и фактическое значение, случай, параметры, seed — чтобы
  воспроизвести.
- Большие данные — длиной, местом расхождения или хешем, а не целиком.
- Пропуск — средствами framework и с причиной (`#[ignore = "…"]`, `  skip`).

## Тесты самого runner

`tests/test_runner.py` — unittest, запускающий runner подпроцессом: логи, сводки, коды выхода,
прерывание; без сети и Docker:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_runner.py
```
