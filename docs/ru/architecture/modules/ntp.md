[English](../../../architecture/modules/ntp.md) | Русский

# `ntp`

SNTP-клиент секции `ntp`: обмен при старте, затем раз в интервал; хранит смещение часов и, где
это делает sing-box (Linux, `write_to_system`), пишет системное время. Смещение — это и время
процесса (`ours_clock::Clock`), по которому TLS, REALITY и Shadowsocks 2022 проверяют
сертификаты и метки времени; без секции `ntp` после перезагрузки оно сбрасывается к системному,
после записи системного времени — обнуляется. Ошибки логируются и не валят конфигурацию:
недоступный сервер времени не должен мешать прокси.

| | |
|---|---|
| Крейт | `ours-mod-ntp`, `modules/system/ntp` |
| Feature бинарника | `ntp` |
| Features крейта | нет |

## `requires`

`dial` — запрос идёт через диалер конфигурации (`detour`, `netns`, метка, DNS для адреса
сервера); диалер даёт фабрика, которую публикует `dial` (`ours_config::dial`), `DialTable` — из сервисов.

## `provides`

- `Provide::Section { key: "ntp" }` — секция включается присутствием, сервер пишется как
  `host:port`, диалер — в блоке `dial`.
- `Provide::Schema { name: "ntp" }`.
- `Provide::Unit(Unit)` — компонент `Ntp` действующей конфигурации. `build` переиспользует
  работающий, если план его не трогал (`Ntp::reusable`); `commit` запускает новый, а заменяемый
  работает, пока не стартует преемник. Неудачный старт часы не меняет.

Синтаксис: [`ntp`](../../usage/config/ntp.md).

## Зависимости

`ours-ntp-wire` (пакет SNTP и расчёт смещения), `ours-clock` (время процесса), `ours-api`, `ours-bufpool`,
`ours-codec`, `ours-json`, `rustix` (`time`, запись системных часов).

## Устройство

- `src/lib.rs` — `Ntp` (`build`, `reusable`, `set_dial_table`, `start`, `close`, `clock`),
  `MODULE`, юнит и разбор секции.
- `src/service.rs` — сам клиент: обмен по UDP с одним сервером через диалер, цикл по интервалу.
- `src/options.rs` — опции и схема.

## Тесты

`modules/system/ntp/tests/instance.rs` — старт/стоп с экземпляром, сохранение или замена при
reload; юнит-тесты в `src/service.rs`.
