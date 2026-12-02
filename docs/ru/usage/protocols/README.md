[English](../../../usage/protocols/README.md) | Русский

# Протоколы

Inbound принимает соединения, outbound их отправляет. Внутри inbound'а или outbound'а имя
протокола — ключ его блока (поля `type` нет). С ним идут [общие блоки](../blocks/README.md) (`tls`,
`transport`, `dial`, `mux`, `reload`). Как устроены секции `inbounds` и `outbounds`, группы и
маршрутизация — в [конфигурации](../config/README.md).

```yaml
inbounds:
  local:              # имя (тег) inbound'а
    mixed:            # протокол
      listen: 127.0.0.1:1080
outbounds:
  proxy:              # имя outbound'а
    shadowsocks:      # протокол
      server: ss.example.com:8388
      method: 2022-blake3-aes-128-gcm
      password: 8JCsPssfgS8tiRwiMlhARg==
route:
  final:
    outbound: proxy
```

Адреса пишутся одной строкой: `listen: host:port` у inbound, `server: host:port` у outbound
(`[2001:db8::1]:443` для IPv6). Отдельные поля `listen_port`/`server_port` — ошибка.

## Список

<div class="ours-filter" data-column="1" data-all="Все"></div>

| Протокол | Вид | inbound | outbound | Транспорт | Mux | UDP | Совместим с | Описание |
|---|---|---|---|---|---|---|---|---|
| [`anytls`](anytls.md) | TLS | да | да | — | — | UoT | sing-box | AnyTLS: TLS с паддингом против анализа длин |
| [`block`](block.md) | маршрут | — | — | — | — | — | — | Отказ в соединении: действие маршрута `to: block`, а не outbound |
| [`direct`](direct.md) | прокси | да | да | — | — | да | — | Прямое соединение / вход с фиксированным адресом назначения |
| [`http`](http.md) | прокси | да | да | — | — | — | sing-box | HTTP-прокси (`CONNECT` и обычные запросы) |
| [`mixed`](mixed.md) | локальный | да | — | — | — | да | — | HTTP и SOCKS на одном порту |
| [`hysteria`](hysteria.md) | QUIC | да | да | QUIC | — | да | sing-box | Hysteria v1 поверх QUIC |
| [`hysteria2`](hysteria2.md) | QUIC | да | да | QUIC | — | да | sing-box, Hysteria 2 | Hysteria 2 поверх QUIC |
| [`mtproto`](mtproto.md) | прокси | да | — | — | — | — | Telegram | Прокси Telegram (MTProxy) с поддельным TLS |
| [`shadowsocks`](shadowsocks.md) | прокси | да | да | v2ray-plugin | sing-mux | да | sing-box, Xray | Shadowsocks AEAD и 2022 |
| [`shadowtls`](shadowtls.md) | TLS | да | да | — | — | — | sing-box | ShadowTLS v1–v3: рукопожатие с настоящим сайтом |
| [`socks`](socks.md) | прокси | да | да | — | — | да | sing-box | SOCKS4/4a/5 |
| [`redirect`](redirect.md) | локальный | да | — | — | — | — | — | Прозрачный прокси Linux для TCP через `redirect`/`SO_ORIGINAL_DST` |
| [`tproxy`](tproxy.md) | локальный | да | — | — | — | да | — | Прозрачный прокси Linux TPROXY, `auto_nft` |
| [`tun`](tun.md) | локальный | да | — | — | — | да | — | TUN-устройство с `auto_route` и `auto_redirect` |
| [`trojan`](trojan.md) | TLS | да | да | все | sing-mux | да | sing-box, Xray | Trojan поверх TLS |
| [`tuic`](tuic.md) | QUIC | да | да | QUIC | — | да | sing-box, TUIC v5 | TUIC v5 поверх QUIC |
| [`vless`](vless.md) | TLS | да | да | все | sing-mux, mux.cool | XUDP | sing-box, Xray | VLESS: Vision, REALITY, XUDP, mux, VLESS Encryption |
| [`wireguard`](wireguard.md) | UDP | endpoint | endpoint | — | — | да | sing-box, WireGuard | WireGuard: секция `endpoints`, и вход, и выход |

Вид: поверх чего работает протокол или для чего он нужен (`local` — только для своей машины или
роутера). Транспорт: [транспорты](../transports/README.md), поверх которых он работает (все пять:
`ws`, `grpc`, `http`, `httpupgrade`, `xhttp`), свой QUIC или `v2ray-plugin` у Shadowsocks. Mux: блок
[`mux`](../blocks/mux.md) (sing-mux) и mux.cool у VLESS. UDP: `UoT` — UDP внутри TCP-потока;
`shadowtls` оборачивает другой протокол, и UDP везёт он, если умеет. Совместим с: с чем сторона ours
этого протокола работает на другом конце.

Протоколов `vmess`, `naive`, `ssh`, `tor`, `selector`/`urltest`
(для выбора есть [группы](../config/README.md)) нет.

## Общее для всех

- Адрес inbound `listen: host:port` — в блоке протокола, сокетные настройки (`interface`, `fwmark`, `tcp`, `udp`) — блок `listener` —
  [listen.md](../blocks/listen.md).
- Параметры дозвона outbound — блок [`dial`](../blocks/dial.md).
- `network` (у тех протоколов, где есть) — `tcp`, `udp` или список; по умолчанию оба.
- Поле `users` у входов: каждый пользователь может иметь `name` — им подписываются журнал и
  статистика; без `name` пользователь обозначается номером.
- Устаревшие поля sing-box (`sniff`, `domain_strategy` у входов — см.
  [listen.md](../blocks/listen.md); `override_*` у `direct` outbound) отвергаются при загрузке.
