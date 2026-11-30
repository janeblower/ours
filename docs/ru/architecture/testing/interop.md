[English](../../../architecture/testing/interop.md) | Русский

# Интероп: `tests/interop`

Совместимость на проводе с sing-box: наш клиент против их сервера, их клиент против нашего и
наш против нашего. Только loopback, нужны собранные бинарники обоих.

## Состав

- `pair.py` — одно описание конфигурации (`Entity`: вид, порт, TLS, `detour`, транспорт, mux,
  члены, особые для каждого формата), выписываемое и в sing-box JSON, и в наш YAML (`write`).
  Протокольные члены в форматах совпадают, отличается обёртка. `INTEROP_LOG=trace` — полный
  лог упавшего случая (по умолчанию `debug`).
- `vless_singbox.py` — VLESS и sing-mux: параллельные TCP/UDP, повторные потоки, адреса
  пакетов, транспорты, TLS/REALITY (ключи — `sing-box generate reality-keypair`), SOCKS-detour.
  Сертификаты — `modules/system/tls/tests/data`. Флаги: `--quick` (только sing-mux поверх
  TCP), `--udp-only`, `--socks-only`, `--match <текст>`, `--start-at <метка>` (продолжить с
  упавшего случая).
- `protocols_singbox.py` — `anytls`, `shadowtls`, `hysteria`, `hysteria2`, `tuic`, `trojan`
  и `shadowsocks` с sing-mux и UoT, плагины Shadowsocks (`ss-plugin`). Каждый случай: клиент с
  SOCKS-inbound и сервер, отдающий в `direct`; направления `ours-to-go`, `go-to-ours`,
  `ours-to-ours`; восемь потоков дважды — TCP-эхо 128 КиБ и UDP-датаграммы 1, 1200 и 9000 байт.
  Случаи TCP Brutal (`brutal`, `brutal-off`) ждут отказа сервера и проверяют причину в логе
  клиента: модуля ядра tcp-brutal на стенде нет. Плагины: сервер `obfs-local` — эмулятор
  `obfs_server.py` (simple-obfs `obfs-server`), сервер `v2ray-plugin` — его бинарник
  (`--v2ray-plugin`, без него случаи пропускаются). `--match <текст>`.
- `vless_xray_mux.py` — mux.cool Xray поверх VLESS против Xray (`--xray`): TCP и UDP до 8 КиБ
  (больше mux.cool Xray не несёт); сервер Xray должен увидеть `v1.mux.cool`.

## Запуск

```sh
cargo build -p ours
python3 tests/run.py -- python3 tests/interop/vless_singbox.py \
  --ours "${CARGO_TARGET_DIR:-target}/debug/ours" --sing-box <путь к sing-box 1.14.4>
python3 tests/run.py -- python3 tests/interop/protocols_singbox.py \
  --ours "${CARGO_TARGET_DIR:-target}/debug/ours" --sing-box <путь к sing-box 1.14.4> \
  --v2ray-plugin <путь к v2ray-plugin>
python3 tests/run.py -- python3 tests/interop/vless_xray_mux.py \
  --ours "${CARGO_TARGET_DIR:-target}/debug/ours" --xray <путь к xray>
```

`v2ray-plugin` собирается из форка с современными зависимостями (`github.com/teddysun/v2ray-plugin`,
`go build`): у v1.3.2 `shadowsocks/v2ray-plugin` старый quic-go, и он падает на новых Go. Его
сервер принимает только mux.cool: с `mux=0` не работает и клиент sing-box.

Бинарник sing-box брать проверенной версии (1.14.4), а не любой из `PATH`; benchlab хранит
скачанные ядра в своём `cores/<ядро>/<версия>/`.

## Связь с benchlab

Совместимость с Xray и полная матрица «клиентское ядро → серверное ядро» по всем протоколам,
транспортам и пресетам сети — benchlab в режиме `--mode compat` (см.
[Бенчмарки](benchmarks.md)). `tests/interop` остаётся быстрым точечным прогоном против
sing-box без namespaces и sudo.
