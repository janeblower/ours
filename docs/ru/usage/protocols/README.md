[English](../../../usage/protocols/README.md) | Русский

# Протоколы

Inbound принимает соединения, outbound их отправляет. Протокол — ключ блока внутри
inbound/outbound, поле `type` не пишется; рядом — [общие блоки](../blocks/README.md) (`tls`,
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

| Протокол | inbound | outbound | Описание |
|---|---|---|---|
| [`anytls`](anytls.md) | да | да | AnyTLS: TLS с паддингом против анализа длин |
| [`block`](block.md) | — | — | Отказ в соединении: действие маршрута `to: block`, а не outbound |
| [`direct`](direct.md) | да | да | Прямое соединение / вход с фиксированным адресом назначения |
| [`http`](http.md) | да | да | HTTP-прокси (`CONNECT` и обычные запросы) |
| [`mixed`](mixed.md) | да | — | HTTP и SOCKS на одном порту |
| [`hysteria`](hysteria.md) | да | да | Hysteria v1 поверх QUIC |
| [`hysteria2`](hysteria2.md) | да | да | Hysteria 2 поверх QUIC |
| [`mtproto`](mtproto.md) | да | — | Прокси Telegram (MTProxy) с поддельным TLS |
| [`shadowsocks`](shadowsocks.md) | да | да | Shadowsocks AEAD и 2022 |
| [`shadowtls`](shadowtls.md) | да | да | ShadowTLS v1–v3: рукопожатие с настоящим сайтом |
| [`socks`](socks.md) | да | да | SOCKS4/4a/5 |
| [`redirect`](redirect.md) | да | — | Прозрачный прокси Linux для TCP через `redirect`/`SO_ORIGINAL_DST` |
| [`tproxy`](tproxy.md) | да | — | Прозрачный прокси Linux TPROXY, `auto_nft` |
| [`tun`](tun.md) | да | — | TUN-устройство с `auto_route` и `auto_redirect` |
| [`trojan`](trojan.md) | да | да | Trojan поверх TLS |
| [`tuic`](tuic.md) | да | да | TUIC v5 поверх QUIC |
| [`vless`](vless.md) | да | да | VLESS: Vision, REALITY, XUDP, mux, VLESS Encryption |
| [`wireguard`](wireguard.md) | endpoint | endpoint | WireGuard: секция `endpoints`, и вход, и выход |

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
