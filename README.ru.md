# ours

[English version](README.md)

**Прокси-ядро для Linux, которое меняешь на ходу.** Один статический бинарник на Rust. Совместим по проводу с sing-box и Xray.

## Почему ours

| | ours | sing-box | Xray |
|---|---|---|---|
| Перезагрузка | Пересобирается только изменённое; незатронутые соединения живут | Пересоздаёт всё | Перезапуск |
| Почему соединение ушло туда | Трасса каждого соединения, `ours explain` | — | — |
| Управление | Встроенный дашборд и Admin API | Clash API, внешний UI | gRPC API |
| Собрать только нужное | По протоколу, inbound и outbound отдельно (`build.toml`) | Build tags | — |

## Замеры

> **Числа — заглушки. Их заменят реальные замеры.**

| | ours | sing-box | Xray | tachyon |
|---|---|---|---|---|
| Пропускная способность, TCP (Гбит/с) | **XX** | XX | XX | XX |
| CPU на ГБ UDP (%) | **XX** | XX | XX | XX |
| Время старта (мс) | **XX** | XX | XX | XX |
| RSS в простое (МБ) | **XX** | XX | XX | XX |

Методика: [docs/ru/architecture/testing/benchmarks.md](docs/ru/architecture/testing/benchmarks.md).

## Что внутри

- **Перезагрузка на ходу.** `SIGHUP`, `--watch`, дашборд или обновление подписки. Для inbound, outbound или правила выбираете, что переживёт перезагрузку. `ours check --diff` показывает, что пересоберётся.
- **Трассы маршрутизации.** Каждое соединение хранит inbound, домен, цепочку групп и шаги правил, которые его направили.
- **Свой стек TLS 1.3** с отпечатками браузеров для uTLS и REALITY. kTLS и `splice` на пути данных.
- **Прозрачный прокси:** TPROXY, redirect, TUN. nftables настраивает сам процесс.
- **Протоколы:** VLESS (Vision, REALITY, XUDP, mux.cool, VLESS Encryption), Trojan, Shadowsocks, Hysteria 2, TUIC v5, AnyTLS, ShadowTLS v1-v3, WireGuard, MTProxy.
- **Транспорты:** WebSocket, gRPC, HTTP, HTTPUpgrade, XHTTP.
- **WireGuard / AmneziaWG с AES-GCM**, о котором стороны договариваются в рукопожатии. С обычными пирами остаётся ChaCha20 ([подробнее](docs/ru/usage/protocols/wireguard.md#ciphers)).

## Установка

```sh
curl -fsSL https://janeblower.github.io/ours/install.sh | sh
```

Интерактивный установщик для Debian-подобных систем и OpenWrt. Или скачайте статический бинарник
(x86_64 или aarch64, обычный или сжатый UPX) из
[релизов](https://github.com/janeblower/ours/releases/latest):

```
https://github.com/janeblower/ours/releases/latest/download/ours-<x86_64|aarch64>-linux[-upx]
```

## Быстрый старт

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
ours run -c config.yaml --watch --dashboard 127.0.0.1:9090
curl -x socks5h://127.0.0.1:1080 https://www.example.com/
```

Ещё: [сервер на VPS](docs/ru/usage/examples/server.md), [роутер](docs/ru/usage/examples/router.md), [десктоп](docs/ru/usage/examples/desktop.md).

## Своя сборка

Нужен бинарник поменьше? Соберите только то, чем пользуетесь, в своём форке, без локального тулчейна.

1. Сделайте форк и включите в нём Actions.
2. Поправьте `build.toml`: ненужное — в `false`. Inbound и outbound протокола — отдельные ключи.
3. Actions → Release → Run workflow.
4. Бинарники (x86_64, aarch64, обычные и UPX) появятся в Releases форка как prerelease с тегом `build-<n>`.

Локально: `python3 dist/build.py --config my.toml`
([подробнее](docs/ru/usage/install.md#сборка-без-лишних-протоколов)).

## Документация

[Сайт документации](https://janeblower.github.io/ours/) · [Ограничения](docs/ru/usage/limitations.md) · [Переход с sing-box](docs/ru/usage/migration.md) · [Changelog](CHANGELOG.md) · [Участие](CONTRIBUTING.md) · [Безопасность](SECURITY.md)

Версия 0.1.0, только Linux. До 1.0 минорный релиз может изменить формат конфигурации, командную строку или Admin API.

## Лицензия

GPL-3.0-or-later, без гарантий ([LICENSE](LICENSE)). Часть кода написана по исходникам sing-box,
библиотек sing-*, Xray-core, REALITY, miekg/dns и других проектов; авторы и лицензии перечислены в
[NOTICE](NOTICE) и [LICENSES](LICENSES).

ours — независимый проект, не связанный с sing-box, Xray, WireGuard и AmneziaWG и не одобренный
ими. В нём есть криптография и обфускация трафика; пользователи сами отвечают за соблюдение
правил, которые применимы к их использованию, ввозу и вывозу. Опубликованного независимого аудита
его реализаций TLS 1.3, WireGuard и HTTP/2 нет.
