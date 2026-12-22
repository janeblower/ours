---
aside: false
---

[English](../index.md) | Русский

# ours

<div class="ours-home" markdown>

Прокси-ядро для Linux-серверов и роутеров. Говорит на протоколах sing-box и Xray, поставляется
одним статическим бинарником и собирается только из выбранных функций.
{ .lead }

```sh
curl -fsSL https://janeblower.github.io/ours/install.sh | sh
```

Debian, Ubuntu и OpenWrt; x86_64 и aarch64. Скрипт спрашивает, прежде чем что-то менять.
[Другие способы](usage/install.md)
{ .ours-small }

## Документация

<div class="ours-cols" markdown>

<div markdown>

### Начало

- [Установка](usage/install.md)<span>Бинарники релизов, x86_64 и aarch64</span>
- [Первый конфиг](usage/first-config.md)<span>Сервер VLESS + REALITY и клиент к нему</span>
- [Примеры](usage/examples/README.md)<span>VPS, роутер, десктоп</span>
- [Переход с sing-box](usage/migration.md)<span>Что чему соответствует</span>

</div>

<div markdown>

### Руководства

- [Маршрутизация](usage/config/route/README.md)<span>Правила, наборы правил, группы</span>
- [DNS](usage/config/dns/README.md)<span>Апстримы, FakeIP, adblock</span>
- [Подписки](usage/config/subscriptions/README.md)<span>Ссылки, Xray, Clash</span>
- [Своя сборка](usage/build.md)<span>Выбор функций, форк, релиз</span>

</div>

<div markdown>

### Справочник

- [Протоколы](usage/protocols/README.md)<span>Входы и выходы</span>
- [Транспорты](usage/transports/README.md)<span>WS, gRPC, HTTP, XHTTP</span>
- [Конфигурация](usage/config/README.md)<span>Все секции и поля</span>
- [CLI](usage/cli.md) · [Admin API](usage/config/admin.md)<span>Команды и эндпоинты</span>

</div>

</div>

## Сравнение

<div markdown>

| | ours | sing-box | Xray |
|---|---|---|---|
| VLESS + REALITY + Vision | ↑ <span class="ours-cap" title="упор в канал">19,3</span> ↓ 9,8 Гбит/с<br>CPU 0,30 с/ГБ<br>16 КиБ на соединение | ↑ 12,0 ↓ 6,0 Гбит/с<br>CPU 0,53 с/ГБ<br>110 КиБ на соединение | ↑ 9,7 ↓ 4,6 Гбит/с<br>CPU 0,71 с/ГБ<br>149 КиБ на соединение |
| VLESS + TLS + Vision | ↑ <span class="ours-cap" title="упор в канал">19,3</span> ↓ 9,8 Гбит/с<br>CPU 0,33 с/ГБ<br>16 КиБ на соединение | ↑ 12,3 ↓ 6,1 Гбит/с<br>CPU 0,63 с/ГБ<br>89 КиБ на соединение | ↑ 9,9 ↓ 4,6 Гбит/с<br>CPU 0,69 с/ГБ<br>171 КиБ на соединение |
| Shadowsocks 2022 (AES-128-GCM) | ↑ 18,8 ↓ 9,6 Гбит/с<br>CPU 0,36 с/ГБ<br>7 КиБ на соединение | ↑ 11,7 ↓ 7,6 Гбит/с<br>CPU 0,50 с/ГБ<br>57 КиБ на соединение | ↑ 9,6 ↓ 4,1 Гбит/с<br>CPU 0,63 с/ГБ<br>198 КиБ на соединение |
| Память в простое | 12,9 МиБ | 58,6 МиБ | 34,1 МиБ |

</div>

Одно ядро CPU на прокси с каждой стороны, две облачные машины с каналом около 19 Гбит/с, iperf3 в 4
потока, медиана трёх прогонов. CPU — время прокси на стороне клиента на гигабайт отдачи; память —
прокси на стороне клиента. <span class="ours-cap">19,3</span> — предел канала, а не ядра; потолок
загрузки через TLS — около 9,8: расшифровывает клиент. ours master `f4a8d82f` (до v0.1.0), sing-box 1.14.7, Xray
26.11.9, декабрь 2026. [Как мы измеряем](architecture/testing/benchmarks.md)
{ .ours-small }

</div>
