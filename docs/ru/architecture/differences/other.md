[English](../../../architecture/differences/other.md) | Русский

# Прочее

## Секции верхнего уровня

Список секций — `crates/native-config/src/entity.rs` (`TOP_LEVEL`); другая секция — ошибка
`configuration: unknown field`.

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `endpoints` | **частично**: только `wireguard` | `TOP_LEVEL`, `Provide::Endpoint` | редко нужно: Tailscale, OpenConnect, OpenVPN |
| `services`: `ssm-api`, `resolved`, `derp`, `hysteria2-realm`, `ccm`, `ocm`, `oom-killer`, `usbip` | **нет** | `TOP_LEVEL` | `ssm-api`, `resolved`, `derp`, realm — редко нужно; `ccm`/`ocm` (прокси для Claude Code/Codex), `usbip`, `oom-killer` — мусор для прокси-ядра роутера |
| `certificate_providers` (ACME, Tailscale, Cloudflare Origin CA) | **нет** | `TOP_LEVEL` | см. [tls.md](tls.md) |
| `experimental.clash_api`, `experimental.v2ray_api` | **нет**: ``experimental: `clash_api` is not supported`` | `crates/native-config/src/version.rs` (`experimental`) | `clash_api` — сделать, если нужны сторонние панели (yacd/metacubexd); `v2ray_api` (статистика по gRPC) — редко нужно. Своё управление — Admin API (`app/ui`) |
| `log` | **есть** | `app/ours/src/log.rs` | — |
| Уровень неудавшегося соединения | **иначе**: отказ или недоступность адресата клиента через `direct` и несуществующее имя — `info`; у эталона любая неудача — `error`. Неудача выхода дойти до своего сервера остаётся `error` | `modules/system/dispatch/src/lib.rs` (`destination_failed`) | — (`error` значит сбой прокси, а не то, о чём попросил клиент) |
| `subscriptions`, `groups`, `rule_sets`, `reload` | **сверх эталона** | — | — |

## NTP и часы

| Что | Статус | Где | Оценка |
|---|---|---|---|
| Часы контроля перегрузки TUIC по времени NTP (`congestion_meta1.DefaultClock` в sing-quic) | **нет**: перегрузка считается по монотонным часам | `crates/quic` | мусор: для интервалов нужны монотонные часы, поправка NTP их только сдвигает |
| `write_to_system` | **иначе**: после записи системного времени поправка обнуляется; эталон применяет её к уже исправленным часам ещё раз до следующего обмена | `modules/system/ntp/src/service.rs` | — |

## Сетевые пространства имён и dial

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `network_namespaces` с `type: unshare` | **нет** | `modules/system/dial/src/lib.rs` (`network_namespaces`) | редко нужно |
| `dial.protect_path` | **нет** | `modules/system/dial/src/block.rs` (`decode`) | платформа (Android VpnService) |
| `dial.domain_strategy`, `dial.domain_resolver` | **иначе**: отказ с указанием на `dns.rules` с условием `outbound` | `modules/system/dial/src/block.rs` (`decode`) | — (дизайн, см. [design.md](design.md)) |
| Перебор адресов домена при `dial` | **иначе**: RFC 8305 (чередование семейств, попытка каждые `fallback_delay`, по умолчанию 250 мс) вместо `DialParallel` эталона (семейство целиком, второе через 300 мс) | `modules/system/dial/src/lib.rs` (`connect_staggered`) | — |
| `tcp_multi_path` | есть, если ядро поддерживает MPTCP | `libs/net-sys/src/lib.rs` | — |
| `tcp_congestion` у входов и выходов, `route.default_tcp_congestion` (YAML: `tcp.congestion`, `route.dial.tcp.congestion`) | **сверх эталона**: `TCP_CONGESTION`; алгоритм, которого нет в `tcp_available_congestion_control`, — ошибка загрузки с подсказкой `modprobe` | `libs/net-sys/src/lib.rs` (`check_tcp_congestion`), `crates/config/src/options/listen.rs` | — |

## Служебные загрузки HTTP

Загрузки подписок, удалённых rule-set и списков Adblock, а также `tools fetch` отправляют
`User-Agent: ours/<версия>` по умолчанию (`ours_http::USER_AGENT`, `crates/http/src/lib.rs`). Для подписок и удалённых rule-set можно задать
свой `User-Agent` в заголовках соответствующей конфигурации.

## Кэш-файл

| Что | Статус | Где | Оценка |
|---|---|---|---|
| Формат | **иначе**: каталог с журналами вместо bbolt; файл sing-box на месте каталога — ошибка | `modules/system/cache/src/enabled.rs` | — (дизайн) |
| `store_selected`, `store_mode` (из `clash_api`) | **иначе**: выбор групп `manual` хранится всегда; режима Clash нет | там же, `modules/routing/group/src/lib.rs` | — |
| Блокировка каталога одним процессом (`check` каталог не открывает) | **иначе** | там же (`Lock`) | — |

## Командная строка и процесс

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `generate ech-keypair`, `vapid-keypair`; `tools synctime`, `networkquality`, `stun`; `rule-set format`, `rule-set merge`, `rule-set upgrade`; `merge` | **нет** | `app/ours/src/cli.rs` | `merge` — противоречит одному файлу; остальное — редко нужно |
| `generate tls-keypair` | **иначе**: ключ ECDSA P-256, где эталон делает RSA 2048; срок и имя сертификата — как у эталона | `app/ours/src/generate.rs` | — |
| `tools fetch` | **иначе**: только HTTP/1.1, без `http3://` | `app/ours/src/tools.rs` | — |
| `rule-set convert` | **сверх эталона**: `-t dat --category` — категории `geosite.dat`/`geoip.dat` в `.srs` | `app/ours/src/rule_set.rs` | — |
| `format` | **иначе**: только пробелы и пустые строки YAML, см. [config-format.md](config-format.md) | `app/ours/src/format.rs` | — |
| `explain`, `check --diff/--view/--fetch`, `clean` (`auto-nft clean`), `schema` | **сверх эталона** | `app/ours/src/{explain,diff,auto_nft}.rs`, `main.rs` (`schema`) | — |
| `client list/add/remove/export` (модуль [`clients`](../modules/clients.md)), раздел «Клиенты» дашборда и `/api/clients*` | **сверх эталона**: пиры WireGuard (ключи, адрес, запись в `config_file` или YAML) и их конфигурации `wg`/`awg`/QR/sing-box/Xray; ссылки `vless://`, `hysteria2://`, `tuic://` и подписка | `modules/config/clients`, `app/ours/src/clients.rs` | — |
| Несколько конфигураций и каталог `-C` | **иначе**: один `-c` или `-C`, в каталоге один YAML | `app/ours/src/main.rs` (`parse_args`, `native_options`) | см. [config-format.md](config-format.md) |
| Перезагрузка по `SIGHUP` | **есть**: пересобирается только изменённое (см. [design.md](design.md)) | `app/ours/src/main.rs` (`reload`) | — |
| `--watch` | **сверх эталона** | `app/ours/src/main.rs` (`changes`) | — |
| Платформенные клиенты (`libbox`, графические клиенты) | **нет** | — | мусор для ядра на Linux |
