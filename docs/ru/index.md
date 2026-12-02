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

!!! warning "Заглушка"
    Эти числа ещё не измерены. Их заменят результаты замеров.

<div class="ours-num" markdown>

| 4 vCPU × 25 %, VLESS + REALITY | ours | sing-box | Xray |
|---|---|---|---|
| Пропускная способность, Гбит/с | н/д | н/д | н/д |
| CPU на Гбит/с | н/д | н/д | н/д |
| Память в простое, МБ | н/д | н/д | н/д |
| Бинарник, МБ (сборка для роутера) | н/д | — | — |

</div>

[Как мы измеряем](architecture/testing/benchmarks.md)
{ .ours-small }

</div>
