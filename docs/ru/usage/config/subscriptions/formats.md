[English](../../../../usage/config/subscriptions/formats.md) | Русский

# Форматы подписок

Формат определяется по содержимому, не по заголовкам и не по `User-Agent`. Любой формат может
быть дополнительно закодирован в base64.

| Формат | Как узнаётся |
|---|---|
| Xray JSON | JSON-объект или массив объектов с `outbounds`, где у элемента есть `protocol` |
| Clash / mihomo YAML | YAML с `proxies:`; якоря и merge keys здесь допустимы |
| Ссылки | Строки `схема://…`, по одной на строке |

Формат sing-box JSON и SIP008 не читаются: такая подписка даёт ошибку «формат не распознан».
Пустой ответ (`""`, `[]`, `{}`) — ошибка «нет серверов»; прежние серверы при этом остаются.

## Протоколы

Серверы становятся выходами протоколов `vless`, `trojan`, `shadowsocks`, `socks`, `http`,
`anytls`, `shadowtls`, `hysteria`, `hysteria2`, `tuic`. Сервер протокола, которого нет в этой
сборке, пропускается с причиной `protocol … is not built in`.

### Ссылки

| Схема | Протокол |
|---|---|
| `vless://` | VLESS |
| `trojan://` | Trojan |
| `ss://` | Shadowsocks (в том числе с транспортом Xray) |
| `socks://`, `socks4://`, `socks4a://`, `socks5://`, `socks5h://` | SOCKS |
| `http://`, `https://` | HTTP-прокси |
| `hysteria://`, `hy://` | Hysteria |
| `hysteria2://`, `hy2://` | Hysteria 2 |
| `tuic://` | TUIC v5 |
| `anytls://` | AnyTLS |

У REALITY в ссылках `pbk`, `sid` и `pqv` становятся `public_key`, `short_id` и `mldsa65_verify`
блока [reality](../../blocks/reality.md).

### Clash / mihomo

`proxies` типов `ss`, `vless`, `trojan`, `hysteria`, `hysteria2`, `tuic`, `anytls`, `socks5`,
`http`. `dialer-proxy` на другой сервер той же подписки сохраняется как цепочка.

### Xray JSON

`outbounds` с `protocol` `vless`, `trojan`, `shadowsocks`, `socks`, `http`, `hysteria`
(Hysteria 2 в Xray). Служебные `freedom`, `blackhole`, `dns`, `loopback` серверами не считаются.
`proxySettings.tag` / `dialerProxy` на сервер того же документа сохраняются как цепочка.
`realitySettings.mldsa65Verify` становится `mldsa65_verify` блока REALITY.

## Что пропускается

Сервер, который нельзя выразить, пропускается с причиной; остальные серверы подписки берутся.
Пропущенное видно в журнале (`subscription …: skipped …`), в `check --fetch` и в дашборде.

| Что | Где встречается |
|---|---|
| VMess, naive, mieru, Snell, SSH, TrustTunnel | ссылки, Clash |
| ShadowsocksR, ShadowQUIC, GOST relay, ZeroTier, WireGuard | Clash, ссылки (SSR) |
| VLESS flow, отличный от `xtls-rprx-vision` (`xtls-rprx-vision-udp443` читается как `xtls-rprx-vision`) | все |
| Транспорт QUIC (V2Ray), заголовок TCP `http` поверх TLS, неизвестные транспорты | ссылки, Xray |
| Плагины Shadowsocks, кроме `obfs-local` (`obfs`, `simple-obfs`) и `v2ray-plugin` в режиме `websocket`; Shadowsocks-слой trojan-go | Clash, ссылки |
| Маскировка HTTP у Clash, слои, меняющие рукопожатие | Clash |
| XHTTP `download-settings` у Clash (форма mihomo) | Clash |
| `finalmask` Xray, меняющие обмен (`sudoku`, `header-custom`, `salamander` вне Hysteria 2) | Xray, ссылки |
| TUIC v4, SOCKS поверх TLS | ссылки, Clash |
| Опции, указывающие на файлы этого роутера (`cert`, `ca`) | ссылки |
| Отпечаток uTLS, которого нет, у REALITY | все |
| Цепочка через сервер, который пропущен или не входит в подписку | все |

`fragment` и `noise` из `finalmask` Xray не меняют обмен с сервером и просто игнорируются.
`salamander` у Hysteria 2 становится `obfs`: с `packetSize` — `gecko` с этими размерами, без
него — `salamander`. `obfs=gecko` в ссылке и `obfs: gecko` у Clash — тоже `gecko`.

## Группы провайдера

Группы из подписки становятся группами `<подписка>/<имя>` (см. `import_groups` в
[Подписках](README.md#группы-провайдера-import_groups)). Способ выбора переводится так:

| Clash `type` | `rank` |
|---|---|
| `select` | `manual` |
| `url-test` | `delay` |
| `fallback` | `order` |
| `load-balance` | `order` с `pick: all`; `spread` по `strategy`: `round-robin`, `sticky-sessions` → `sticky`, иначе `hash` |
| `relay` | не берётся |

| Балансировщик Xray (`strategy.type`) | `rank` |
|---|---|
| `leastPing` | `delay` |
| `leastLoad` | `stable` с `pick` = `expected`, `samples` = `sampling`, `spread: random` |
| `roundRobin` | `order`, `pick: all`, `spread: round-robin` |
| `random` и прочие | `order`, `pick: all`, `spread: random` |

URL и интервал проб берутся из группы Clash (`url`, `interval`, `tolerance`) или из
`observatory`/`burstObservatory` Xray. Интервал длиннее 30 минут задаёт и `idle_timeout`.

Участник, которого нет после фильтров, выпадает из группы; группа без участников не создаётся.
`DIRECT`, `REJECT` и подобные встроенные имена участниками не становятся.
