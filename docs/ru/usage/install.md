[English](../../usage/install.md) | Русский

# Установка и первый запуск

ours работает только в Linux: сборка под другую цель (macOS, Windows, BSD, Android)
останавливается ошибкой из `ours-net-sys`. Готовые бинари публикуются с релизами и ставятся
установщиком ниже; иначе бинарь собирается из исходников.

## Установщик

На Linux x86_64 и aarch64 проще всего интерактивный установщик, от root:

```sh
curl -fsSL https://janeblower.github.io/ours/install.sh | sh
```

Он определяет систему (Debian-подобная с systemd или OpenWrt с procd), архитектуру и свободное
место и спрашивает по каждому параметру; Enter принимает значение по умолчанию в скобках:
архитектуру, сборку (по умолчанию UPX-сжатый бинарь, если места мало, как на overlay в OpenWrt),
версию (`latest` или тег), путь к бинарю (`/usr/local/bin/ours` в Debian, `/usr/bin/ours` в
OpenWrt), каталог конфигурации (`/etc/ours`) и нужно ли ставить и включать сервис. После сводки
спрашивает `Install? [Y/n]`. Без терминала принимает все значения по умолчанию.

Установщик скачивает бинарь из релиза на GitHub, сверяет его с `SHA256SUMS` и ставит
[unit systemd](#запуск-как-служба) или скрипт procd
[`dist/openwrt/ours.init`](../../../dist/openwrt/ours.init) того же релиза, проверенные так же.
Существующую конфигурацию он не перезаписывает; новый бинарь сначала проверяет её в окружении
работающей службы (откуда берутся значения `${NAME}`), и если отвергает, ничего не заменяется
(`--force` ставит всё равно). Берутся они только у службы `ours` systemd или procd, которая запущена
от root из установленного бинаря: если в конфигурации есть `${NAME}`, запустите её до обновления, а
если она остановлена, работает от другого пользователя или запускается иначе — используйте `--force`.
Переменные, вписанные в сам init-скрипт или unit, который обновление переписывает, тоже его
останавливают: перенесите их в [файл env](#на-openwrt) или в drop-in-файл. Если после установки служба
не работает, это ошибка. Если конфигурации
нет, записывает конфигурацию из раздела [Первый запуск](#первый-запуск), читаемую только root, и проверяет её
через `ours check`. Без `systemctl` (Alpine, Void) просит `--no-service`.

| Флаг | Значение |
|---|---|
| `--yes` | Принять все значения по умолчанию, ничего не спрашивая |
| `--arch x86_64\|aarch64` | Архитектура |
| `--upx`, `--plain` | UPX-сжатый или обычный бинарь |
| `--version <тег>` | Тег релиза вместо последнего |
| `--bin <путь>`, `--conf-dir <каталог>` | Путь к бинарю, каталог конфигурации |
| `--no-service` | Не ставить сервис |
| `--force` | Ставить, даже если новый бинарь отвергает существующую конфигурацию |
| `--uninstall` | Удалить бинарь и сервис, конфигурацию оставить |
| `--purge` | С `--uninstall`: удалить и каталог конфигурации |

Чтобы прочитать скрипт до запуска, скачайте `install.sh` и запустите `sh install.sh`.

## Что нужно

- [rustup](https://rustup.rs). Версия Rust закреплена в `rust-toolchain.toml`, при первой сборке
  rustup поставит её сам вместе с целью `x86_64-unknown-linux-musl`.
- Компилятор C (`gcc` или `clang`) и `make`: часть криптографии написана на C и ассемблере, а на
  x86_64 и aarch64 в бинарь собирается аллокатор jemalloc (feature `jemalloc`; без неё и на других
  архитектурах работает системный malloc).
- Для статической сборки — `musl-gcc` (пакет `musl-tools` в Debian и Ubuntu).

## Платформы

| Платформа | Чем проверено |
|---|---|
| Linux x86_64, glibc | все тесты и Clippy |
| Linux x86_64, musl (статический) | сквозные сценарии в Docker, в том числе против sing-box; релиз гоняет их на публикуемом бинаре |
| Linux aarch64, glibc | кросс-сборка, `ours version` под qemu; тесты там не запускаются |
| Linux aarch64, musl (статический): бинарь релиза | запрос через него на aarch64-раннере; тесты там не запускаются |
| Другие архитектуры Linux (MIPS, ARMv7) | не проверяются: могут собраться, но ничего не обещано |

Rust: 1.100.1 или новее (`rust-version` в `Cargo.toml`, проверяется этим toolchain); версия, на которой
ведётся разработка, закреплена в `rust-toolchain.toml`.

QUIC берётся из форка quinn 0.11, закреплённого в `[patch.crates-io]`, поэтому ours собирается
только из git: `cargo install ours` из crates.io не сработает. Зачем форк и что в нём изменено —
[Форк quinn](../architecture/build.md#форк-quinn).

## Требования к ядру

Разрабатывается на ядре 6.18. Что нужно отдельным возможностям:

| Возможность | Что нужно от ядра и прав |
|---|---|
| Входы и выходы по сети, маршрутизация, DNS | Ничего особенного |
| [`tproxy`](protocols/tproxy.md) | Модули `nft_tproxy`, `nf_tproxy_ipv4`, `nf_tproxy_ipv6`; с `auto_nft` ещё `nf_tables`, `nft_fib_inet` и `nf_conntrack_netlink`, права `CAP_NET_ADMIN` |
| [`redirect`](protocols/redirect.md) | Свои правила `redirect`/`dnat` в nftables или iptables |
| [`tun`](protocols/tun.md) | `/dev/net/tun`, права `CAP_NET_ADMIN`; с `auto_redirect` — `nf_tables`, `nft_redir`, `nft_nat`, `nft_reject_inet` |
| [WireGuard](protocols/wireguard.md) | `mode: userspace` — `/dev/net/tun`, `CAP_NET_ADMIN`, сегментация UDP на устройстве с Linux 6.2 (на старом ядре работает без неё); `mode: kernel` — модуль `wireguard` или `amneziawg` |
| [kTLS](blocks/tls.md#ktls-нестабильно) (нестабильно, отдельная сборка) | Модуль `tls`; смена ключей TLS 1.3 в ядре — Linux 6.14, на старом ядре соединение с ней закрывается с ошибкой |

Модули грузятся так: `sudo modprobe -a nft_tproxy nf_tproxy_ipv4 nf_tproxy_ipv6 nft_fib_inet nf_conntrack_netlink`.

## Сборка

Из корня репозитория:

```sh
cargo build -p ours --release
```

Бинарь — `target/release/ours`. Он динамически связан с glibc той системы, где собран.

Статический бинарь, который запускается на любом Linux той же архитектуры, включая OpenWrt:

```sh
cargo build -p ours --release --target x86_64-unknown-linux-musl
```

Бинарь — `target/x86_64-unknown-linux-musl/release/ours`.

Для aarch64 (Raspberry Pi, роутеры, ARM-серверы) — кросс-сборка на x86_64 с `gcc-aarch64-linux-gnu`:

```sh
rustup target add aarch64-unknown-linux-gnu
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
cargo build -p ours --release --target aarch64-unknown-linux-gnu
```

Или сборка прямо на aarch64-машине той же командой, что и на x86_64. Какие платформы чем
проверяются — в разделе [Платформы](#платформы).

Проверка сборки:

```sh
./target/release/ours version
```

`version` печатает версию и список собранных features.

## Сборка без лишних протоколов

Как собрать без ненужных протоколов — в [Своей сборке](build.md).

## Установка

Других файлов бинарю не нужно, достаточно скопировать его в `PATH`:

```sh
sudo install -m 755 target/release/ours /usr/local/bin/ours
```

Права: порт ниже 1024 требует `CAP_NET_BIND_SERVICE`; `tun` и `auto_nft` требуют
`CAP_NET_ADMIN`; `tproxy` и `dial.fwmark` — `CAP_NET_ADMIN` или `CAP_NET_RAW`; `dial.interface` на
Linux до 5.7 — `CAP_NET_RAW`. Без них хватит прав обычного пользователя. `ours check`
предупреждает, если конфигурации нужно то, чего у процесса нет; при запуске отказ называет нужную
capability.

## Первый запуск

Минимальная конфигурация — локальный SOCKS5- и HTTP-прокси, который соединяется напрямую.
`config.yaml`:

```yaml
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080

outbounds:
  direct:
    direct:

route:
  final:
    outbound: direct
```

Проверить конфигурацию, ничего не открывая, и запустить:

```sh
ours check -c config.yaml
ours run -c config.yaml
```

Проверить из другого терминала:

```sh
curl -x socks5h://127.0.0.1:1080 https://www.example.com/
curl -x http://127.0.0.1:1080 https://www.example.com/
```

Без `-c` берётся `config.yaml` из текущего каталога. Остальные флаги —
[Командная строка](cli.md).

## Запуск как служба

Unit для systemd — [`dist/systemd/ours.service`](../../../dist/systemd/ours.service): бинарь в
`/usr/local/bin/ours`, конфигурация в `/etc/ours/config.yaml`.

```sh
sudo install -m 644 dist/systemd/ours.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ours
sudo systemctl reload ours   # перечитать конфигурацию (SIGHUP)
```

Что в нём важно:

- `Type=notify` отмечает службу готовой после запуска слушателей и дашборда, если он включён.
- `TimeoutStopSec=15s` задаёт предельное время ожидания остановки для systemd.
- `Restart=always` и `StartLimitIntervalSec=0` — процесс перезапускается после любого выхода,
  сколько бы раз он ни упал.
- `ExecStopPost=-ours clean` — после выхода, в том числе по SIGKILL или OOM, убирает таблицы
  nftables и правила маршрутизации `auto_nft` и `tun`. Иначе они продолжают уводить трафик
  хоста и LAN в закрытый порт. Следующий `ours run` убирает их и сам, но без супервизора его
  может не быть.
- `LimitNOFILE=1048576` — лимит открытых файлов. `ours run` и сам поднимает мягкий лимит до
  жёсткого при старте (как Go-рантайм), но жёсткий лимит задаёт только тот, кто запускает.

Процесс работает от root: `tun`, `tproxy` и `auto_nft` нужен `CAP_NET_ADMIN`. Unit оставляет ему
только нужные прокси возможности (сетевые, сохранение владельца перезаписанного файла, чтение
чужих процессов для правил по процессу), без новых привилегий, с `/usr`, `/boot` и `/etc` только
для чтения, кроме каталога конфигурации, и с файлами, читаемыми только root. Конфигурации, которая
пишет в другое место под `/etc`, нужен этот путь в `ReadWritePaths=`.

`netns` в [`dial`](blocks/dial.md) или [`listener`](blocks/listen.md) нужен ещё `CAP_SYS_ADMIN`,
которого в unit нет: с ним процесс мог бы смонтировать поверх того, что unit держит только для
чтения. Установщик добавляет его drop-in-файлом, если в конфигурации встречается `netns`; иначе
добавьте сами:

```sh
mkdir -p /etc/systemd/system/ours.service.d
printf '[Service]\nCapabilityBoundingSet=CAP_SYS_ADMIN\n' >/etc/systemd/system/ours.service.d/netns.conf
systemctl daemon-reload && systemctl restart ours
```

Возможности drop-in-файла добавляются к возможностям unit. Установщик переписывает unit при каждом
обновлении, а drop-in-файлы не трогает: изменения держите в них (`systemctl edit ours`) —
`ReadWritePaths=`, а также `Environment=` или `EnvironmentFile=` для значений `${NAME}` из
конфигурации. `ExecStopPost` их тоже получает.

### На OpenWrt

Установщик переписывает `/etc/init.d/ours` при каждом обновлении. Переменные для значений `${NAME}`
из конфигурации кладите в файл `env` рядом с ней, `/etc/ours/env`: его установщик не трогает.

```sh
(umask 077; cat >/etc/ours/env) <<'EOF'
# комментарий
SS_PASSWORD=любой текст, "кавычки" и $знаки тоже
EOF
/etc/init.d/ours restart
```

- Строка — `ИМЯ=значение`, имя из латинских букв, цифр и `_`, не с цифры. Пустые строки и строки,
  начинающиеся с `#`, пропускаются; любая другая не берётся, о ней предупреждение в журнале
  (`logread -e ours`).
- Значение — всё после первого `=` до конца строки, как написано: кавычки, пробелы и `\` входят в
  него, ничего не раскрывается и не выполняется. В `EnvironmentFile=` systemd кавычки снимаются. Из
  двух строк с одним именем действует последняя.
- Файл читается при старте: после правки нужен `restart`, а не `reload`. `ours clean`, который скрипт
  вызывает после остановки, получает те же переменные.
- Файл должен быть доступен для чтения только root (`chmod 600`), иначе скрипт предупреждает.

`sysupgrade` не сохраняет ни конфигурацию, ни этот файл, если не указать:
`echo /etc/ours/ >>/etc/sysupgrade.conf`. Бинарь и init-скрипт не сохраняются: после него запустите
установщик снова, с `--force`, если в конфигурации есть `${NAME}`.

## Сервер и клиент

Пример пары «сервер VLESS/REALITY + клиент» с генерацией ключей — в
[Сервере](examples/server.md). Другие протоколы — в
[Протоколах](protocols/README.md).

## Дальше

- [Конфигурация](config/README.md) — устройство файла, маршрутизация, DNS.
- [Дашборд и Admin API](dashboard.md) — наблюдать за работающим процессом из браузера.
