[English](../../../usage/config/inbounds.md) | Русский

# `inbounds` — входы

Вход принимает соединения: слушает адрес и разбирает протокол клиента. Что делать с соединением
дальше, решают [правила маршрутизации](route/README.md): сниффинг и перехват DNS — действия
правил, а не свойства входа.

```yaml fragment
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080
  socks-lan:
    socks:
      listen: 192.168.1.1:1080
      users:
        - username: alice
          password: secret
```

Ключ — имя входа. Под ним ровно один блок протокола и, если протокол их принимает, общие блоки.

## Протоколы

| Блок | Что принимает |
|---|---|
| `mixed` | HTTP-прокси и SOCKS на одном порту |
| `http` | HTTP-прокси |
| `socks` | SOCKS4/4a/5 |
| `direct` | Соединения как есть, с заданным адресом назначения |
| `tproxy` | Прозрачный перехват Linux (TPROXY), с `auto_nft` |
| `redirect` | Прозрачный перехват TCP Linux через `redirect` |
| `tun` | TUN-устройство с `auto_route` и `auto_redirect` |
| `shadowsocks`, `vless`, `trojan`, `anytls`, `shadowtls` | Серверная сторона прокси-протоколов |
| `hysteria`, `hysteria2`, `tuic` | Прокси-протоколы поверх QUIC |
| `mtproto` | Прокси Telegram (MTProxy) |

Поля каждого протокола — [Протоколы](../protocols/README.md). Адрес прослушивания — одна строка
`listen: хост:порт`; общие поля слушателя — [listen](../blocks/listen.md).

Протокол, которого нет в этой сборке, — ошибка с перечнем доступных; протокол, которого нет
вовсе (`vmess`, `naive`, …), — ``unknown inbound type `vmess` ``.

## Общие блоки

| Блок | Протоколы |
|---|---|
| `tls` | `http`, `mixed`, `trojan`, `vless`, `anytls`, `hysteria`, `hysteria2`, `tuic` |
| `transport` | `trojan`, `vless` |
| `mux` | `vless`, `trojan`, `shadowsocks` |
| `listener` | все |
| `reload` | все |

Блока `dial` у входа нет: параметры его сокета задаются в блоке [`listener`](../blocks/listen.md)
рядом с блоком протокола. Лишний блок —
ошибка ``inbound `x`: `socks` takes no `tls` block``.

Пример: VLESS с TLS и WebSocket.

```yaml fragment
inbounds:
  vless-in:
    vless:
      listen: 0.0.0.0:443
      users:
        - name: alice
          uuid: bf000d23-0752-40b4-affe-68f7707a9661
      tls:
        certificate_path: cert.pem
        key_path: key.pem
      transport:
        ws:
          path: /ws
```

Блоки: [tls](../blocks/tls.md), [транспорты](../transports/README.md), [mux](../blocks/mux.md),
[listener](../blocks/listen.md), [reload](../blocks/reload.md).

## Имена входов

Имя входа используется в условии `inbound` правил `route` и `dns`, в `explain --inbound`,
в дашборде. Имена входов — отдельное пространство: вход может называться так же, как выход.
Несуществующее имя в условии `inbound` — ошибка сборки:
``route names inbound `typo`, which is not in the configuration``.

Входы, которые создаёт `dns.listen`, получают первые свободные имена из `dns`, `dns-1`, …
(см. [DNS](dns/README.md)).

## Перезагрузка

При перезагрузке вход, настройки которого не изменились, продолжает работать без перерыва.
Изменённый вход пересобирается: новый принимает сокет прежнего, если адрес тот же. Что происходит
с уже принятыми соединениями — [`reload`](reload.md).

Смена только `users` вход не пересобирает: у `http`, `mixed`, `socks`, `shadowsocks`, `trojan`,
`anytls`, `hysteria`, `hysteria2`, `tuic`, `vless` и `mtproto` новый список действует сразу.
Неверный список (например, ключ не под `method` у `shadowsocks`) отклоняет перезагрузку целиком.

Пользователь, которого убрали или в записи которого изменилось что угодно (ключ, имя, `flow`),
теряет доступ вместе с перезагрузкой: его соединения и сеансы закрываются при любой политике
[`reload`](reload.md), в том числе `keep`. Сеанс — то, внутри чего идёт много соединений:
QUIC-соединение `hysteria`, `hysteria2` и `tuic`, сеанс `anytls`, соединение с
[`mux`](../blocks/mux.md). Со старым ключом клиент больше не войдёт. Соединения остальных
пользователей продолжают работать. То же верно для пользователей `shadowtls`, хотя их смена
пересобирает вход, и для всех пользователей удалённого входа.

- Пользователей без `name` не различить: если убран или изменён один из них, закрываются все
  соединения этого входа без имени пользователя. Клиенты с верным ключом подключатся снова.
- Две записи с одним именем на одном входе считаются одним пользователем.
- У входа с одним `password` и без `users` (`shadowsocks`, `shadowtls` v2) отзывать доступ не у
  кого: после смены пароля открытые соединения остаются, если политика не `close`.
