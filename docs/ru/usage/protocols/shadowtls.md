[English](../../../usage/protocols/shadowtls.md) | Русский

# `shadowtls`

ShadowTLS v1, v2, v3. Клиент проводит настоящее TLS-рукопожатие с настоящим сайтом
(`handshake`), сервер ShadowTLS пересылает его и лишь наблюдает; после рукопожатия по тому же
соединению идёт трафик вложенного протокола — без обёртки (v1), в записях application data
(v2) или в записях, подписанных HMAC (v3). Для наблюдателя это TLS-сессия с настоящим сайтом.
Совместим с `shadowtls` sing-box.

ShadowTLS сам не несёт адреса назначения — это обёртка для другого протокола, обычно
[Shadowsocks](shadowsocks.md):

- на сервере вход `shadowtls` отдаёт расшифрованное соединение входу, указанному в `detour`;
- на клиенте outbound `shadowtls` только устанавливает соединение с сервером, а другой
  outbound ходит через него с помощью `dial.detour`.

## Inbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `version` | `1`, `2`, `3` | `1` | Версия протокола |
| `password` | строка | — | Пароль (v2) |
| `users` | список `{name, password}` | — | Пользователи (v3, обязательно) |
| `handshake` | блок | обязательно, кроме `wildcard_sni` | Сайт для рукопожатия: `server: host:port` и необязательный блок `dial` (`interface`, `fwmark`, `detour`…) |
| `handshake.by_sni` | словарь «SNI → блок как `handshake`» | — | Отдельный сайт для отдельных SNI; `handshake_for_server_name` sing-box — ошибка с подсказкой |
| `strict_mode` | bool | `false` | v3: строгий режим, как `strict_mode` sing-box |
| `wildcard_sni` | `off`, `authed`, `all` | `off` | Рукопожатие с сайтом из SNI клиента (порт 443): `authed` — только для прошедших проверку, `all` — для всех |
| `detour` | имя inbound | — | Куда отдать соединение после рукопожатия; несуществующее имя — ошибка сборки |

Сокетные настройки — блок [`listener`](../blocks/listen.md). Блока `tls` у inbound нет: TLS ведёт
настоящий сайт.

## Outbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `server` | `host:port` | обязательно | Адрес сервера ShadowTLS |
| `version` | `1`, `2`, `3` | `1` | Версия |
| `password` | строка | — | Пароль (v2) или пароль пользователя (v3) |

Блок [`tls`](../blocks/tls.md) обязателен: `sni` — имя сайта из `handshake` сервера. v1
принудительно использует TLS 1.2; v3 требует uTLS и без блока `utls` берёт отпечаток
`chrome`. Блок [`dial`](../blocks/dial.md) — как обычно.

## Пример: Shadowsocks поверх ShadowTLS v3

Сервер:

```yaml
inbounds:
  shadowtls-in:
    shadowtls:
      listen: ":443"
      version: 3
      users:
        - name: alice
          password: shadow-secret
      handshake:
        server: www.example.com:443
      detour: ss-in
  ss-in:
    shadowsocks:
      listen: 127.0.0.1:8388
      method: 2022-blake3-aes-128-gcm
      password: dPbOJ32Gm1iOmcGttUzeBQ==
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
```

Клиент:

```yaml
outbounds:
  ss:
    shadowsocks:
      method: 2022-blake3-aes-128-gcm
      password: dPbOJ32Gm1iOmcGttUzeBQ==
    dial:
      detour: shadowtls-out
  shadowtls-out:
    shadowtls:
      server: st.example.com:443
      version: 3
      password: shadow-secret
      tls:
        sni: www.example.com
        utls:
          fingerprint: chrome
route:
  final:
    outbound: ss
```

У `ss` нет `server`: соединение всё равно устанавливает `shadowtls-out`.

> Адрес сайта здесь пишется `server: host:port`, как и у [REALITY](../blocks/reality.md)
> (`handshake.server`); отдельный `server_port` — ошибка.
