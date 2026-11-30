# ours

[English version](README.md)

ours — прокси-платформа для Linux на Rust. Говорит на протоколах sing-box и Xray (VLESS с
REALITY и Vision, Trojan, Shadowsocks 2022, Hysteria 2, TUIC, AnyTLS, ShadowTLS, WireGuard и
другие) и совместима с ними по сети: любая сторона соединения может быть ours, sing-box или Xray.

Что даёт сверх этого: один бинарь, статический с musl; собственный стек TLS 1.3 с отпечатками
браузеров для uTLS и REALITY; kernel TLS и `splice`, где данные может нести ядро; прозрачное
проксирование (TPROXY, redirect, TUN) с nftables, которые процесс настраивает сам; правила
маршрутизации и DNS, подписки и дашборд, встроенный в бинарь.

Статус: версия 0.1.0, релизов пока нет. До 1.0 минорный релиз может менять формат
конфигурации, командную строку и Admin API; каждое такое изменение записывается в
[CHANGELOG.md](CHANGELOG.md) вместе с тем, что писать вместо прежнего.

Только Linux. Путь данных построен на интерфейсах Linux (`splice`, kernel TLS, netlink, TPROXY,
nftables), и общие для протоколов типы потоков их несут, поэтому сборки под macOS, Windows, BSD
и Android нет; сборка под любую другую цель останавливается ошибкой из `ours-net-sys`.

Конфигурация — собственный YAML-формат: протоколы совпадают с sing-box и Xray, но JSON-файл
sing-box не принимается и не конвертируется. Что во что переходит — [Переход с
sing-box](docs/ru/usage/migration.md).

## Протоколы

| Протокол | Inbound | Outbound |
|---|---|---|
| VLESS (Vision, REALITY, XUDP, mux.cool, VLESS Encryption) | да | да |
| Trojan | да | да |
| Shadowsocks (AEAD, 2022) | да | да |
| Hysteria, Hysteria 2 | да | да |
| TUIC v5 | да | да |
| AnyTLS | да | да |
| ShadowTLS v1–v3 | да | да |
| WireGuard | endpoint | endpoint |
| SOCKS 4/4a/5, HTTP | да | да |
| mixed (HTTP и SOCKS на одном порту) | да | — |
| direct | да | да |
| TPROXY, redirect, TUN | да | — |

Транспорты: WebSocket, gRPC, HTTP, HTTPUpgrade, XHTTP; мультиплексирование: sing-mux (smux,
yamux, h2mux). Полный список со всеми параметрами — в [docs/usage/protocols](docs/ru/usage/protocols/README.md).

## Платформы

| Платформа | Чем проверено |
|---|---|
| Linux x86_64, glibc | все тесты и Clippy |
| Linux x86_64, musl (статический) | сквозные сценарии в Docker, в том числе против sing-box |
| Linux aarch64, glibc | кросс-сборка, `ours version` под qemu; тесты там не запускаются |
| Другие архитектуры Linux (aarch64 musl, MIPS, ARMv7) | не проверяются: могут собраться, но ничего не обещано |

Какие модули и версии ядра нужны каждой возможности — в
[установке](docs/ru/usage/install.md#требования-к-ядру).

Rust: 1.99 или новее (`rust-version` в `Cargo.toml`, проверяется этим toolchain); версия, на которой
ведётся разработка, закреплена в `rust-toolchain.toml`. Минимальная версия поднимается, только
когда это нужно изменению, и не выше стабильного релиза перед закреплённым; каждое поднятие
записывается в [журнал изменений](CHANGELOG.md).

## Сборка

Готовых бинарей пока нет: они появятся с релизами, когда будет включён CI. Нужны [rustup](https://rustup.rs), компилятор C (`gcc` или `clang`) и `make`. Версия Rust закреплена в
`rust-toolchain.toml`, rustup поставит её при первой сборке.

Из корня репозитория:

```sh
cargo build -p ours --release
./target/release/ours version
```

Бинарь — `target/release/ours`. Для статического бинаря, который запускается на любом Linux той
же архитектуры, включая OpenWrt, нужен ещё `musl-gcc` (пакет `musl-tools` в Debian и Ubuntu):

```sh
cargo build -p ours --release --target x86_64-unknown-linux-musl
```

Ненужные протоколы можно не собирать, см. [установку](docs/ru/usage/install.md).

QUIC берётся из форка quinn 0.11, закреплённого в `[patch.crates-io]`, поэтому ours собирается
только из git: `cargo install ours` из crates.io не сработает. Зачем форк и что в нём изменено —
[Форк quinn](docs/ru/architecture/build.md#форк-quinn).

## Быстрый старт

Локальный SOCKS5- и HTTP-прокси, который соединяется напрямую. Сохраните как `config.yaml`:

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

```sh
ours check -c config.yaml
ours run -c config.yaml
```

Из другого терминала:

```sh
curl -x socks5h://127.0.0.1:1080 https://www.example.com/
```

## Сервер и клиент: VLESS через REALITY

REALITY не нужен сертификат: всем, у кого нет ключа, сервер отвечает как настоящий сайт (здесь
`www.example.com`; выберите чужой сайт с TLS 1.3). Ключи и идентификаторы генерируются на любой
машине:

```sh
ours generate reality-keypair   # PrivateKey — серверу, PublicKey — клиенту
ours generate uuid
ours generate rand 8 --hex      # short_id
```

Сервер, `server.yaml` (порт 443 требует root или `CAP_NET_BIND_SERVICE`):

```yaml
inbounds:
  vless-in:
    vless:
      listen: ":443"
      users:
        - name: alice
          uuid: <uuid>
          flow: xtls-rprx-vision
      tls:
        sni: www.example.com
        reality:
          handshake:
            server: www.example.com:443
          private_key: <PrivateKey>
          short_id: ["<short_id>"]

outbounds:
  direct:
    direct:

route:
  final:
    outbound: direct
```

Клиент, `client.yaml`, с локальным прокси из быстрого старта на входе:

```yaml
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080

outbounds:
  proxy:
    vless:
      server: <адрес сервера>:443
      uuid: <uuid>
      flow: xtls-rprx-vision
      tls:
        sni: www.example.com
        utls:
          fingerprint: chrome
        reality:
          public_key: <PublicKey>
          short_id: "<short_id>"

route:
  final:
    outbound: proxy
```

Запустите `ours run -c server.yaml` на сервере и `ours run -c client.yaml` на клиенте и проверьте
тем же `curl`. Любая из сторон может быть sing-box или Xray с соответствующими настройками.

## Документация

- [Установка и первый запуск](docs/ru/usage/install.md)
- [Готовые конфигурации](docs/ru/usage/examples/README.md): сервер на VPS, роутер, клиент с подпиской
- [Неполадки и частые вопросы](docs/ru/usage/troubleshooting.md)
- [Ограничения](docs/ru/usage/limitations.md): что есть в sing-box и Xray, но нет в ours
- [Использование](docs/ru/usage/README.md): командная строка, конфигурация, протоколы, транспорты,
  дашборд
- [Переход с sing-box](docs/ru/usage/migration.md): соответствие форматов конфигурации
- [Архитектура](docs/ru/architecture/README.md): для тех, кто меняет код
- [Запуск тестов с нуля](docs/ru/architecture/testing/first-run.md): что нужно, где нужны root,
  модули ядра и Docker

## Участие

Сообщения об ошибках, исправления и работа над протоколами приветствуются: как сообщить об
ошибке, что проверить перед pull request и как писать коммиты — в [CONTRIBUTING.md](CONTRIBUTING.md).

## Безопасность

Об уязвимостях сообщайте приватно, не в публичных issue: см. [SECURITY.md](SECURITY.md).

## Лицензия и отказ от гарантий

ours распространяется по GPL-3.0-or-later без гарантий. См. [LICENSE](LICENSE).
Часть кода написана по исходникам sing-box, библиотек sing-*, Xray-core, REALITY,
miekg/dns и других проектов. Авторы и лицензии сторонних компонентов перечислены в
[NOTICE](NOTICE), тексты лицензий собраны в [LICENSES](LICENSES).

ours — независимый проект. Он не связан с sing-box, Xray, WireGuard или AmneziaWG и не одобрен
ими. Товарные знаки принадлежат соответствующим правообладателям.

ours предназначен для проксирования и маршрутизации сетевого трафика. В программе есть
криптография и средства маскировки трафика. Пользователи сами выясняют, какие правила
применяются к использованию, ввозу и вывозу программы.
У проекта нет опубликованного независимого аудита собственных реализаций TLS 1.3, WireGuard и HTTP/2.
