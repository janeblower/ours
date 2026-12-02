[English](../../architecture/build.md) | Русский

# Сборка бинарника

Что входит в бинарник `ours`, решают Cargo features его манифеста
(`app/ours/Cargo.toml`). Ядро о features не знает: оно получает готовый список модулей и
проверяет его ([Порядок модулей](kernel/modules.md)).

## Профиль сборки: `build.toml`

`build.toml` в корне репозитория перечисляет, что собирать, таблицами ключей `true`/`false`; в
поставке включено всё, как в `default`. `dist/build.py` превращает его в features и запускает
`cargo build -p ours --release --no-default-features --features ...`:

```sh
python3 dist/build.py                            # build.toml
python3 dist/build.py --config router.toml --target x86_64-unknown-linux-musl
python3 dist/build.py --config router.toml --print   # только список features
```

Незнакомые скрипту аргументы уходят в cargo. Ключ соответствует одноимённой feature, с префиксом
таблицы там, где он у features есть (`dns.udp` → `dns-udp`, `transports.ws` → `transport-ws`,
`routing.rules.ip` → `rule-ip`, `protocols.trojan.inbound` → `trojan-inbound`); `enabled` и
`endpoint` — feature самой таблицы. Ключ, которому не соответствует ни одна feature, — ошибка.
Включённый ключ тянет то, что нужно его feature, даже если профиль это выключает (`trojan` тянет
`tls`); что нужно каждому ключу — в [Что от чего зависит](../usage/build.md#что-от-чего-зависит).
`tests/test_build_config.py` проверяет, что профиль из поставки собирает то же, что `default`, и
сверяет эту таблицу с features.

## Список модулей `LIST`

`app/ours/src/modules.rs` — константа `LIST: &[Module]`, по строке на модуль, каждая под
своим `#[cfg(feature = ...)]`. Всегда в списке: `dispatch`, `dial`, `tls`, `cache`, `transport`.
Остальные — под feature с именем модуля (`router`, `dns`, `ntp`, `mux`, `rule-process`,
`subscriptions`, `group`, `transport-ws`, протоколы…). У протокола с двумя сторонами два модуля,
`<протокол>-inbound` и `<протокол>-outbound` (`INBOUND` и `OUTBOUND` крейта); на сторону, которой
нет в `LIST`, ничто не ссылается, и LTO выбрасывает её код.

`modules::get()` один раз (`LazyLock`) строит `Modules::new(LIST).with_known(KNOWN)`; паника
здесь — ошибка сборки, а не конфигурации, и её ловит тест `the_list_is_sound`.

Порядок строк в `LIST` не важен: ядро упорядочивает модули по `requires`.

## Features

| Группа | Features | Что включают |
| --- | --- | --- |
| Протоколы | `<протокол>-inbound`, `<протокол>-outbound` для `direct`, `http`, `socks`, `shadowsocks`, `vless`, `trojan`, `anytls`, `shadowtls`, `hysteria`, `hysteria2`, `tuic`; `<протокол>` включает обе. Только одна сторона: `block`, `mixed`, `tproxy`, `redirect`, `tun`, `mtproto` | крейт модуля (`dep:ours-mod-*`) и модуль этой стороны; протоколы поверх TLS включают и `tls` |
| Мультиплексирование | `mux`, `mux-smux`, `mux-yamux`, `mux-h2`, `mux-xray`, `mux-brutal`, `mux-padding` | модуль `mux` и его поддержка в `vless`, `trojan`, `shadowsocks` (у тех из них, что включены); `mux` включает все шесть: sing-mux поверх smux, yamux, h2mux, клиент mux.cool (ключ `xray`, `v2ray-plugin`), TCP Brutal и padding |
| VLESS | `mux-cool`, `vlessenc` | возможности `ours-mod-vless`; `mux-cool` включает `vless-inbound`; `mux-cool` — сервер mux.cool у inbound'а, модуль `mux` ему не нужен |
| Shadowsocks | `ss-v2ray-plugin` | плагин `v2ray-plugin` (`ours-mod-shadowsocks/v2ray-plugin`); включает крейт, `mux-xray`, `tls`, `transport-ws`; `obfs-local` есть всегда |
| WireGuard | `wireguard`, `wireguard-awg`, `wireguard-ciphers` | модуль `wireguard`; расширения AmneziaWG и согласования шифров ([wireguard](modules/wireguard.md#точки-расширения-awg-ciphers)) |
| Транспорты | `transport-ws`, `transport-http`, `transport-httpupgrade`, `transport-grpc`, `transport-xhttp` | модуль транспорта; `grpc`, `xhttp` и `http` делят HTTP/2-слой `ours-proto` (`h2`); `transport-xhttp` включает и транспорт поверх QUIC (`ours-mod-transport/quic`) |
| TLS | `tls`, `unstable-ktls` | реализация в `ours-mod-tls` (`implementation`, `unstable-ktls`); сам модуль `tls` есть всегда |
| Маршрутизация | `router`, `rule-conditions`, `rule-*`, `rule-set-inline/local/remote/binary`, `rule-process` | модуль `router` и его условия/источники rule-set; `rule-process` — отдельный модуль |
| Группы | `group`, `group-probe` | модуль `group`; probe — выбор по замерам |
| Фильтрация DNS | `adblock` | модуль `adblock` (требует `dns`) |
| DNS | `dns`, `dns-udp`, `dns-tcp`, `dns-tls`, `dns-https`, `dns-quic`, `dns-h3`, `dns-local`, `dns-mdns`, `dns-hosts`, `dns-fakeip` | модуль `dns` (требует `router`) и его транспорты |
| Подписки | `subscriptions`, `sub-links`, `sub-xray`, `sub-clash` | модуль `subscriptions` (runtime) и форматы |
| Сниффинг | `sniff`, `sniff-<протокол>` | сниферы `ours-sniff`; `sniff` — все и поддержка в `dispatch` |
| Прочее | `ntp`, `cache`, `auto-nft`, `api`, `dashboard` | модуль `ntp`; постоянный кеш-файл (`ours-mod-cache/persistence`, `ours-mod-subscriptions/cache`); `auto_nft` tproxy; Admin API и UI |

`default` включает почти всё; вне `default` — отдельные `rule-*`, `sniff-*` (они покрыты
`rule-conditions` и `sniff`), `api` (покрыт `dashboard`) и нестабильный `unstable-ktls`: kTLS не
даёт измеримого выигрыша и ломается там, где TLS в процессе работает. Его тесты —
`cargo test -p ours-mod-tls -p ours-tls13 -p ours-relay -p ours-mod-vless -p ours-mod-http --features
unstable-ktls`.

Крейт `ours-mod-subscriptions` подключён всегда (бинарник использует его типы), но модуль
`subscriptions` попадает в `LIST` только с одноимённой feature.

## `build.rs`

`app/ours/build.rs` обходит `modules/**/src/*.rs` и `app/ui/src/*.rs` (кроме `tests`, `benches`, `examples` и
блока `#[cfg(test)] mod tests`), находит константы `const X: ours_api::Module = ...` и текстом
разбирает их тело. В `OUT_DIR` пишет:

- `known.rs` — `&[Known]`: каждый модуль workspace (собран он или нет) и его слоты
  `(point, key)`, как их дал бы `Provide::slot`. Разбор требует литералов: имя, ключи, точки
  записаны строками, иначе `build.rs` паникует; неизвестный вариант `Provide::*` — тоже паника;
- `uses.rs` — для каждого модуля: модули, от крейтов которых зависит его крейт (по
  `[dependencies]` манифеста), с флагом optional;
- `features.rs` и `enabled.rs` — все features бинарника и включённые в этой сборке
  (по `CARGO_FEATURE_*`).

Тесты в `modules.rs` сверяют их с `LIST`:

- `every_module_of_the_workspace_is_listed_or_left_out_by_its_feature` — у каждого модуля из
  `LIST` слоты совпадают с найденными `build.rs`; каждый модуль не из `LIST` назван feature,
  и эта feature выключена;
- `a_module_requires_the_modules_its_crate_depends_on` — см. [Слои](layers.md);
- `omitted_inbound/outbound_is_refused_with_the_available_types` — для каждого не собранного
  типа загрузка конфигурации падает с «not built in» и списком доступных.

Плюс `const _: () = assert!(requires_are_listed(LIST))` — проверка в const-контексте: feature,
включающая модуль без требуемого, не компилируется.

## «Не собрано»

`KNOWN` нужен ради сообщения об ошибке. `Modules::decoders()` передаёт загрузчику и декодеры
модулей сборки, и `known` всех модулей workspace. Ключ, который есть в `known`, но не в сборке,
даёт `... is not built in (feature `<модуль>`); available: <ключи этой сборки>` (`Decoders::find`,
`crates/api/src/config.rs`); ключ, которого нет нигде, — `unknown ...`. Так же для секций
(`Decoders::decode_section`, `Modules::section`) и источников rule-set. Без `with_known` любая
неизвестная сборке вещь выглядела бы опечаткой.

## Проверка комбинаций: `tests/features.py`

Запускается через `tests/run.py`:

1. `cargo hack check -p ours --each-feature` (с `--clippy` — `clippy -D warnings`);
2. `cargo tree --no-default-features`: минимальная сборка не должна тянуть `rustls`, `ring`,
   `quinn`, `h3`, `tokio-rustls`, `ours-mod-dns`, `ours-mod-router`, `ours-mod-group`, `ours-srs`;
3. для каждой feature из `default` — сборка `default` без неё.

Тесты workspace — отдельно: Cargo унифицирует features между членами workspace.

## Минимальная сборка

`--no-default-features` оставляет ядро, загрузчик, `dispatch`, `dial`, `transport`, модуль `tls`
без реализации и `cache` без файла. Протоколов в ней нет: даже конфигурация без outbound'ов
требует `direct` (ядро добавляет неявный `direct`). Пример:

```sh
cargo build -p ours --release --no-default-features --features direct-outbound,socks-inbound,dns-local
```

`check` строит экземпляр без открытия сокетов и сообщает о не собранном до `run`.

## Цели и профили

- `rust-toolchain.toml` фиксирует toolchain и добавляет цель `x86_64-unknown-linux-musl`;
  E2E-стенд (`tests/e2e/run.sh`) собирает бинарник под неё, как для OpenWrt.
- `rust-version` в `Cargo.toml` — самая старая версия Rust, которой собирается дерево (сейчас
  1.99: Cargo 1.98 не принимает `default-features = false` поверх зависимости workspace с
  включёнными default features). Проверяется заданием `msrv` в CI (`cargo +1.99 check --workspace
  --all-targets`). Поднимается только ради изменения, которому нужна новая версия, не выше
  стабильного релиза перед закреплённым в `rust-toolchain.toml`, с записью в `CHANGELOG.md`.
- aarch64 проверяется кросс-сборкой `aarch64-unknown-linux-gnu` и запуском `ours version` под
  qemu (задание `aarch64` в CI); тесты на aarch64 не запускаются.
- `.cargo/config.toml`: для `target_env = "musl"` линкуется с `-z pack-relative-relocs`, чтобы
  static-pie не читал ~0,5 МиБ RELA при старте. На x86_64 включает VAES-бэкенд `aes` и serial-бэкенд
  `curve25519-dalek`: AVX2-бэкенд X25519 не ускоряет (в пределах 1 % на DH и выводе открытого
  ключа), а тянет `curve25519-dalek-derive` с `syn 2`. Переменная `RUSTFLAGS` заменяет эти флаги,
  поэтому должна их повторять.
- `[profile.release]`: `lto = "fat"`, `codegen-units = 1`, `panic = "unwind"` (паника в задаче
  соединения закрывает только его), `opt-level = "s"`, кроме крейтов, через которые идёт каждый
  пакет или рукопожатие (криптография, relay, QUIC, tokio и т.п.): они остаются на 3. Против 3 для
  всего musl-бинарь меньше на пятую часть; на облачном стенде скорость и CPU на байт — в пределах
  шума, сервер REALITY тратит на рукопожатие ~12 % CPU больше (−2,5 % соединений в секунду). На "s"
  крейты из списка теряют до 10 %, поэтому крейт, который попадает на путь пакета, добавляется в
  список.
- `[profile.dist]` — бинари, которые получают пользователи (артефакт CI): `release` без таблицы
  символов (`strip = "symbols"`), 16,8 МБ вместо 21,0 для musl-бинаря. Настройки оптимизации те же,
  поэтому тесты и замеры, которые собирают `release` и в backtrace которых есть имена функций,
  проверяют код пользователей; без таблицы символов компоновщик оставляет примерно на 200 функций
  меньше (0,3 % `.text`).
- Аллокатор: крейт `ours-alloc` (`libs/alloc`). Feature `jemalloc` (в `default`) ставит
  `tikv-jemallocator` глобальным аллокатором на x86_64 и aarch64; на прочих целях (MIPS) и без
  feature работает системный malloc. Причина —
  malloc musl: один лок на процесс, а пустые группы он сразу отдаёт ядру, и смена размера структуры
  на горячем пути превращается в `mmap`/`munmap` каждые несколько десятков пакетов. На облачном
  стенде jemalloc и mimalloc дают одинаково +7…18 % соединений в секунду к malloc musl при той же
  пропускной способности; jemalloc легче: ~13 МиБ RSS в простое против ~15,5 у mimalloc (у musl
  ~8), на соединение REALITY ~11–13,5 КиБ против 18–22 (замеры — в AUDIT, PERF-06).
  jemalloc собирается из исходников (`configure` и `make`) и лицензирован BSD-2-Clause, обёртка —
  MIT/Apache-2.0 (см. `NOTICE`). Ядро с размером страницы больше 4 КиБ (часть aarch64) требует
  сборки с `JEMALLOC_SYS_WITH_LG_PAGE` под этот размер.
  - Встроенная настройка — `lg_extent_max_active_fit:9` (символ `_rjem_malloc_conf`, переменная
    окружения `_RJEM_MALLOC_CONF` её перекрывает). jemalloc сливает освобождённые большие блоки с
    соседними и по умолчанию не режет запрос из свободного диапазона больше чем в 64 раза его
    размера. smux и yamux освобождают кадры по 16 КиБ пачками: слитые диапазоны перестают годиться
    кадрам, куча растёт в новые страницы, а диапазоны больше 8 МиБ (`oversize_threshold`) сразу
    отдаются ядру — каждый кадр платил отказами страниц, smux терял ~30 %. 2⁹ × 16 КиБ = 8 МиБ:
    кадру годится любой диапазон, который jemalloc держит.
  - Кадры mux читаются в неинициализированную память: `calloc` большого блока, освобождённого
    другим шардом, jemalloc обнуляет через `MADV_DONTNEED`, и с несколькими шардами smux терял
    30–40 % на отказах страниц и TLB shootdown.
  - Цена — память после нагрузки: jemalloc отдаёт грязные страницы за `dirty_decay_ms` (10 с),
    через 3 с после нагрузки smux держит на 15–17 МиБ больше mimalloc.
- `quinn`, `quinn-proto` и `quinn-udp` берутся из форка — см. [Форк quinn](#форк-quinn).
- 32-битный MIPS (MT7621) без 64-битных атомиков: счётчики идут через `ours-atomic64`
  (стандартный атомик или лок); в `ours-mod-ntp` учтён 32-битный `tv_nsec`. Цели MIPS в
  `rust-toolchain.toml` нет, кросс-сборка в репозитории не автоматизирована.

## Лицензии для бинарного релиза

Бинарь статически включает сторонние крейты, стандартную библиотеку Rust и (для `*-linux-musl`)
musl; их лицензии (MIT, BSD, ISC, Apache-2.0 и др.) требуют прикладывать тексты к бинарю. Рядом с
бинарём в архив релиза кладутся `LICENSE` и `THIRD-PARTY-LICENSES.txt`:

```sh
python3 dist/third-party-licenses.py --target x86_64-unknown-linux-musl -o THIRD-PARTY-LICENSES.txt \
    -- --no-default-features --features $(python3 dist/build.py --print)
```

Без аргументов после `--` берутся features по умолчанию. Скрипт обходит обычные и build-зависимости
`ours` для цели по `cargo metadata --locked` и пишет `NOTICE` и `LICENSES/` проекта, затем каждый
крейт: выражение лицензии, источник и файлы `LICENSE*`/`COPYING*`/`NOTICE*` из его пакета.
Крейт вовсе без лицензии — ошибка (код 1). Задание `musl` в CI собирает файл и кладёт его в
артефакт рядом с бинарём. GPL-3.0 §6 вдобавок требует дать исходники: тег релиза, а для форка
quinn — его закреплённый коммит (или `cargo vendor` в архиве исходников).

## Архив исходников с зависимостями

В рабочей копии релиза сгенерируйте настройки подмены источников Cargo и каталог зависимостей:

```sh
cargo vendor --locked --versioned-dirs vendor > .cargo/vendor.toml
cargo --config .cargo/vendor.toml build --offline --locked --release -p ours
```

В архив исходников включите `Cargo.lock`, `.cargo/vendor.toml`, `vendor/` и файлы лицензий
репозитория. Сохраните файлы лицензий, которые Cargo скопировал в `vendor/`. Настройки
Cargo указывают на этот каталог для закреплённой Git-ревизии Quinn и зависимостей из реестра.
Для офлайн-сборки нужны установленный Rust закреплённой версии и системные инструменты
сборки для выбранной платформы.

## Проверка изменений в зависимостях

Повторяющиеся версии показывает `cargo tree --locked -d`, зависимости приложения —
`cargo tree --locked -p ours -e normal`. При сборке по умолчанию приложение использует
`brotli-decompressor` и `ruzstd`. Полный кодек Brotli нужен тестам.
Поддержка Unicode в `regex` нужна для пользовательских регулярных выражений.
RustCrypto — одного поколения (`x25519-dalek` 3, `ml-kem` 0.3, `rand_core` 0.10 с
`getrandom` 0.4); остаются две пары: `getrandom` 0.2 у `ring` 0.17 и `syn` 2/3.

## Форк quinn

QUIC (Hysteria, Hysteria 2, TUIC, VLESS и XHTTP поверх QUIC, DNS over QUIC) идёт через `quinn`
0.11 из форка `github.com/janeblower/quinn`: `[patch.crates-io]` в корневом `Cargo.toml`, ветка
`ours/0.11.12`, коммит закреплён `rev`. Основа — релизный коммит quinn-proto 0.11.19 / quinn-udp
0.5.16 (quinn 0.11.12), поверх — 12 своих коммитов (+1294/−84 строк в 18 файлах).
В форке сохранены версии пакетов Quinn. Точную ревизию определяют по коммиту в `Cargo.toml`
и `Cargo.lock`. В форке сохранены файлы `LICENSE-MIT` и `LICENSE-APACHE` Quinn.

Почему форк, а не апстрим: часть правок меняет поведение на проводе так, чтобы QUIC-клиент
выглядел как Chrome, — у апстрима таких настроек нет и не будет; остальное — производительность,
которую на апстриме ещё не предлагали.

Что отличается от апстрима:

- производительность: драйвер соединения отправляет до 32 датаграмм одним GSO-вызовом (было 10)
  и до 64 за проход (было 20) — на veth и виртуальных NIC каждый вызов стоит прерывания соседнему
  ядру; endpoint принимает до 8 датаграмм (каждая — до пачки GRO) за вызов, а не 32 — буфер
  приёма держит каждую страницу, в которую хоть раз писали, и 32 пачки GRO держали ~3 МиБ на
  endpoint; поиск данных в буфере отправки начинается с последнего сегмента; подтверждения
  потока по порядку обходятся без набора диапазонов;
- окна приёма растут с меньшего начального значения в пределах общего бюджета на endpoint
  (`WindowBudget`, `receive_window_budget`);
- BBR: коэффициенты усиления и число раундов старта настраиваются;
- маскировка под Chrome: номер первого Initial-пакета (`initial_packet_number`), размер номера
  пакета в длинных заголовках по окну (`packet_number_window`), скремблирование CRYPTO-данных
  Initial клиента (`chaos_protection`), отдельные Handshake ACK (`handshake_acks_alone`), пакеты
  без склейки в одну датаграмму (`coalesce_packets`).

`ours-quic` вызывает это API напрямую, поэтому без форка проект не собирается.

Следствия:

- `[patch]` не действует при установке из crates.io: `cargo install ours` невозможен, только
  сборка из git. Офлайн-сборке нужен заранее сделанный `cargo fetch` (или `cargo vendor`);
- исправления безопасности quinn переносятся в форк вручную: часть правок затрагивает
  `connection` и `streams`;
- апстрим `main` ушёл на 0.12; ветка 0.11.x получает только бэкпорты.

От `quinn` зависят только `ours-quic` и `ours-quinn-ext` (`tests/layers.py`, без исключений): модули называют его типы через `ours-quic`, а
собственный API форка (`WindowBudget`, маскировку под Chrome) вызывает только `ours-quic`.

План: правки производительности предложить в апстрим (ветки `send-buffer-*` подготовлены);
маскировку оставить своей; ребейзить форк на каждый новый 0.11.x; переход на 0.12 — отдельная
работа (ребейз правок ядра и правка `ours-quic` и `ours-quinn-ext`).
