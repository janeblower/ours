[English](../../../architecture/modules/README.md) | Русский

# Модули

Модуль — крейт `ours-mod-*` в `modules/<группа>/<каталог>`, который описывает себя константой
`MODULE: ours_api::Module` (`name`, `requires`, `provides`) или `INBOUND` и `OUTBOUND`, когда inbound
и outbound — отдельные features. Бинарник перечисляет модули в
`app/ours/src/modules.rs`, каждый под своей feature; ядро строит из списка реестр слотов
(`ours_kernel::Modules`). Контракт `Module`/`Provide` — [контракт](../contract/README.md), как ядро
собирает и перезагружает экземпляр — [ядро](../kernel/README.md), как модули участвуют в загрузке
YAML — [конфигурация](../config/README.md).

По файлу на крейт; имя файла — имя модуля без `-inbound`/`-outbound`. В каждом: назначение, `requires` и
почему, что `provides`, features, зависимости от `libs/` и `crates/`, файлы `src/`, особенности,
тесты.

Термины, на которые опираются страницы: [`Module` и `Provide`](../contract/module.md),
[`requires`](../contract/requires.md), [точки и расширения](../contract/points.md),
[сервисы](../contract/services.md), [юниты и диспетчер](../contract/unit-dispatcher.md),
[блоки сущностей](../config/blocks.md), [reload](../kernel/reload.md). Библиотеки —
[`libs/`](../libs/README.md), вспомогательные крейты — [`crates/`](../crates/README.md).

## Проверки состава

- `requires_are_listed` в `app/ours/src/modules.rs` — `const`-проверка: модуль, чей
  `requires` не попал в сборку, ломает компиляцию, а не старт.
- `every_module_of_the_workspace_is_listed_or_left_out_by_its_feature` — каждый `MODULE`,
  найденный `build.rs` бинарника в исходниках, либо в списке, либо выключен feature с его именем.
- `a_module_requires_the_modules_its_crate_depends_on` — крейт, вызывающий крейт другого модуля,
  обязан его требовать (необязательная зависимость — только если тот модуль в сборке). Обратное
  не нужно: модуль может пользоваться точкой или сервисом другого по имени (так `dns` требует
  `router`).

## Системные

Всегда в сборке (кроме `ntp`); на них опираются остальные.

- [`dispatch`](dispatch.md) — диспетчер: правила, сниффинг, выбор outbound, relay, политика reload.
- [`dial`](dial.md) — `Dialer`, `detour`, блок `dial`, сетевые пространства имён.
- [`tls`](tls.md) — хранилище корней, блок `tls`, клиент/сервер, uTLS, REALITY, kTLS.
- [`cache`](cache.md) — файл кеша (секция `cache`).
- [`ntp`](ntp.md) — SNTP-клиент и смещение часов.

## Протоколы

- [`anytls`](anytls.md) — AnyTLS: сессии поверх TLS с паддингом.
- [`block`](block.md) — outbound, который отказывает всем.
- [`direct`](direct.md) — прямой outbound и inbound `direct`.
- [`http`](http.md) — HTTP-прокси inbound/outbound.
- [`mixed`](mixed.md) — inbound HTTP и SOCKS на одном порту.
- [`mtproto`](mtproto.md) — inbound MTProto-прокси для Telegram за фальшивым TLS.
- [`hysteria`](hysteria.md) — Hysteria v1 поверх QUIC.
- [`hysteria2`](hysteria2.md) — Hysteria2 поверх QUIC/HTTP/3.
- [`shadowsocks`](shadowsocks.md) — AEAD и 2022.
- [`shadowtls`](shadowtls.md) — ShadowTLS v1–v3.
- [`socks`](socks.md) — SOCKS4/4a/5.
- [`redirect`](redirect.md) — прозрачный прокси TCP через `SO_ORIGINAL_DST`.
- [`tproxy`](tproxy.md) — прозрачный прокси через nftables `tproxy`.
- [`tun`](tun.md) — TUN-устройство: системный стек, `auto_route`, `auto_redirect`.
- [`trojan`](trojan.md) — Trojan.
- [`tuic`](tuic.md) — TUIC v5.
- [`vless`](vless.md) — VLESS, Vision, XUDP, mux.cool, VLESS encryption.
- [`wireguard`](wireguard.md) — endpoint WireGuard: TUN и стек ядра, inbound и outbound.
- [`mux`](mux.md) — sing-mux: smux, yamux, h2mux (блок `mux`).

## Транспорты

- [`transport`](transport.md) — точка `transport` и интерфейс транспортов.
- [`transport-ws`](transport-ws.md) — WebSocket.
- [`transport-http`](transport-http.md) — регистрация HTTP/1.1 и HTTP/2; общий HTTP/2-слой — `ours-proto` с `h2`.
- [`transport-grpc`](transport-grpc.md) — gRPC-lite поверх HTTP/2-слоя `ours-proto`.
- [`transport-httpupgrade`](transport-httpupgrade.md) — HTTP Upgrade.
- [`transport-xhttp`](transport-xhttp.md) — XHTTP (split HTTP) Xray.

## Маршрутизация

- [`router`](router.md) — правила маршрута, rule-set'ы, условия, анализ для `auto_nft`.
- [`rule-process`](rule-process.md) — условия по процессу и пользователю.
- [`group`](group.md) — группы outbound'ов: ручной выбор, пробы, распределение.

## DNS

- [`dns`](dns.md) — серверы, кеш, DNS-роутер, FakeIP, `dns.listen`.
- [`adblock`](adblock.md) — фильтрация клиентских DNS-запросов по спискам AdGuard/hosts.

## Конфигурация и подписки

- [`subscriptions`](subscriptions.md) — подписки: форматы, хранилище, обновление на лету.
- [`clients`](clients.md) — что выдаётся клиентам: пиры WireGuard и их конфигурации, ссылки.

## Граф `requires`

```
dispatch, dial, tls, cache, mux, block, tproxy, redirect, tun,
mtproto                                                     — ничего
direct, socks, ntp, wireguard                               — dial
shadowsocks                                                 — dial (+ mux с `mux`; + tls, transport, transport-ws с `v2ray-plugin`)
transport, http, mixed, anytls, shadowtls, hysteria,
hysteria2, tuic                                             — dial, tls
trojan, vless                                               — dial, tls, transport (+ mux с feature `mux`)
transport-ws, transport-http, transport-httpupgrade,
transport-grpc                                              — transport
transport-xhttp                                             — transport, tls
router, group                                               — tls, cache
rule-process                                                — router
dns                                                         — router, dial, tls, cache
adblock                                                     — dns, dial, tls
subscriptions                                               — tls, cache, dial
clients                                                     — wireguard
```

Порядок старта следует этому графу: требуемый модуль строится и стартует раньше.
