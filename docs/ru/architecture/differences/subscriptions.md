[English](../../../architecture/differences/subscriptions.md) | Русский

# Подписки

У нас: `modules/config/subscriptions` — читатели `links.rs`, `xray.rs`, `clash.rs` (+ `common.rs`,
`xhttp.rs`), применение к конфигурации — `config.rs`, загрузка — `runtime.rs`. В sing-box
подписок нет; эталон здесь — то, что отдают панели: share-ссылки, Xray JSON, Clash/mihomo YAML.
Сервер, который нельзя выразить, пропускается с причиной (`Skipped`), остальные импортируются.

## Форматы

| Что | Статус | Где | Оценка |
|---|---|---|---|
| sing-box JSON (outbounds с `type`) | **нет**: не распознаётся | `modules/config/subscriptions/src/lib.rs` (`READERS`) | не доделано: панели отдают его клиентам sing-box; формат близок к нашим опциям |
| SIP008 (Shadowsocks JSON) | **нет** | там же | не доделано: простой |
| Clash `proxy-providers`, `rule-providers`, правила Clash | **нет**: берутся только `proxies` и `proxy-groups` | `clash.rs` (`read`) | providers — сделать; правила — мусор (у нас свои rule-set'ы) |
| Xray `routing` из подписки | **нет**: берутся `outbounds`, балансировщики и `observatory` | `xray.rs` | мусор: маршруты задаёт пользователь |

## Протоколы

| Что | Где пропускается | Оценка |
|---|---|---|
| VMess | `links.rs`, `clash.rs`, `xray.rs` | не доделано: вместе с протоколом ([protocols.md](protocols.md)) |
| WireGuard | `clash.rs` (`REMOVED`) | не доделано: переводить прокси Clash `wireguard` в endpoint `wireguard` |
| naive, mieru, Snell, SSH, TrustTunnel, `http2://`, `http3://` | `links.rs`, `clash.rs` | naive/SSH/Snell — с протоколами; mieru, TrustTunnel — редко нужно |
| ShadowsocksR | `links.rs`, `clash.rs` (`REMOVED`) | мусор: удалён в sing-box 1.6 |
| ShadowQUIC, GOST relay, ZeroTier | `clash.rs` (`REMOVED`) | мусор |
| TUIC v4 | `links.rs`, `clash.rs` | мусор: v4 устарел |
| SOCKS поверх TLS (Clash `tls: true`) | `clash.rs` | редко нужно |
| Протокол, которого нет в сборке | `lib.rs` (`finish`, `is not built in`) | — |

## Параметры серверов

| Что | Статус | Где | Оценка |
|---|---|---|---|
| VLESS `flow` кроме `xtls-rprx-vision` (`-udp443` → vision) | **нет** | `common.rs` (`vless_flow`) | мусор: прочие flow удалены в Xray |
| Shadowsocks-слой trojan-go | **нет** | `clash.rs` | мусор: trojan-go заброшен |
| Clash `shadow-tls-opts`, `restls-opts`, `jls-opts` как слой | **нет**: «changes the handshake» | `clash.rs` | `shadow-tls-opts` — сделать через `shadowtls` + `detour`; restls/jls — редко нужно |
| Clash маскировка `http` у Shadowsocks | **нет** | `clash.rs` | редко нужно |
| Транспорты: V2Ray QUIC, неизвестные; TCP-заголовок `http` поверх TLS | **нет** | `links.rs`, `xray.rs` | см. [transports.md](transports.md) |
| Транспорты/безопасность Xray у Shadowsocks | **частично** | `links.rs` | — |
| XHTTP `download-settings` у Clash (mihomo пишет их не так, как `downloadSettings` Xray) | **нет**: сервер выпадает | `clash.rs`, `xhttp.rs` (`download_settings`) | редко нужно |
| `finalmask` Xray: `sudoku`, `header-custom`, `salamander` вне Hysteria 2 | **нет**; `fragment`, `noise` игнорируются | `common.rs` (`masks`), `links.rs`, `xray.rs` | см. [transports.md](transports.md) |
| Hysteria (v1) `protocol` кроме `udp` (`wechat-video`, `faketcp`) | **нет** | `links.rs`, `clash.rs` | мусор: `faketcp` требует raw-сокетов, `wechat-video` — маскировка без смысла |
| Опции, ссылающиеся на файлы (`cert`, `ca` в ссылках) | **нет** | `links.rs` | мусор: пути чужой машины |
| REALITY с отпечатком uTLS, которого у нас нет | **нет** | `common.rs` | не доделано: вместе с пресетами `libs/tls13` |
| Цепочка на сервер вне подписки (Xray `proxySettings`, Clash `dialer-proxy`) | **нет**: сервер пропускается | `lib.rs` (`finish`), `config.rs` (`drop_dependents`) | — (дизайн: состав подписки самодостаточен) |
| `vcn`/`verifyPeerCertByName`, `pcs`/`pinnedPeerCertSha256` | есть: `tls.verify_names`, `tls.certificate_sha256` | `common.rs` | — |

## Группы провайдера

| Что | Статус | Где | Оценка |
|---|---|---|---|
| Clash `relay` | **нет** (цепочка, не выбор) | `clash.rs` (`read_group`) | не доделано: через `dial.detour`-цепочку |
| Clash `url-test`/`fallback`: `lazy`, `timeout`, `max-failed-times`, `expected-status` | **молча** | `clash.rs` | редко нужно |
| Xray `leastLoad`: `baselines`, `costs`, `maxRTT`, `tolerance` | **молча**: берутся только `expected` и `sampling` | `xray.rs` (`balancer_rank`) | редко нужно |

## Загрузка

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `User-Agent` по умолчанию | **есть**: `ours/<версия>` (см. [other.md](other.md)); панель, не узнавшая клиента, отдаёт ссылки | `modules/config/subscriptions/src/runtime.rs` | — |
| Разбор `subscription-userinfo` | **есть**: показывается в дашборде | `runtime.rs` (`userinfo`) | — |
| `profile-update-interval`, `profile-title` и прочие заголовки панелей | **нет** | `runtime.rs` | не доделано: `profile-update-interval` может задавать `update` по умолчанию |
| Загрузка через `http_clients` | **нет**: свой клиент, только `via` и `headers` | `runtime.rs` (`get`) | редко нужно |
| `headers` при перенаправлении | **иначе**: перенаправление на другой хост (поддомен — тот же) или с `https` на `http` несёт только `User-Agent`; клиент Go, а с ним sing-box, снимает лишь `Authorization` и cookie, и идентификатор устройства и токен в другом заголовке уходят новому хосту | `crates/http/src/lib.rs` (`moved_away`) | — |
| `check --fetch` печатает имена до `rename` и фильтров | **иначе** | `app/ours/src/subscriptions.rs` (`check_fetch`) | не доделано: показывать и итоговые имена |
