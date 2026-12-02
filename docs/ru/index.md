---
hide:
  - toc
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

<div class="ours-num" markdown>

| | ours | sing-box | Xray |
|---|---|---|---|
| VLESS + REALITY + Vision, отдача, Гбит/с | **19,3** | 12,0 | 9,7 |
| VLESS + REALITY + Vision, загрузка, Гбит/с | **9,8** | 6,0 | 4,6 |
| Trojan + TLS, отдача, Гбит/с | **19,3** | 12,3 | 12,1 |
| Shadowsocks 2022 (AES-128-GCM), отдача, Гбит/с | **18,8** | 11,7 | 9,6 |
| CPU на ГБ, VLESS + REALITY + Vision, с | **0,30** | 0,53 | 0,71 |
| Память на соединение, КиБ | **16** | 110 | 149 |
| Память в простое, МиБ | **12,9** | 58,6 | 34,1 |

</div>

Одно ядро CPU на прокси с каждой стороны, две облачные машины с каналом около 19 Гбит/с, iperf3 в 4
потока, медиана трёх прогонов; память — прокси на стороне клиента. 19,3 — предел канала, а не ours;
потолок загрузки через TLS — около 9,8: расшифровывает клиент. ours master `f4a8d82f`, sing-box
1.14.7, Xray 26.11.9, декабрь 2026. [Как мы измеряем](architecture/testing/benchmarks.md)
{ .ours-small }

</div>
