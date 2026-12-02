[English](../../../usage/protocols/shadowsocks.md) | Русский

# `shadowsocks`

Shadowsocks с AEAD-шифрами и шифрами Shadowsocks 2022 (SIP022), TCP и UDP. Совместим с
`shadowsocks` sing-box, Xray и shadowsocks-rust по тем же методам.

## Методы

| Семейство | `method` | `password` |
|---|---|---|
| AEAD | `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305` | любая строка |
| 2022 | `2022-blake3-aes-128-gcm` | ключ 16 байт в base64 |
| 2022 | `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305` | ключ 32 байта в base64 |

Ключ 2022 можно получить командой `ours generate rand 16 --base64` (для ключа из 32 байт укажите `32`). Потоковые шифры
(`rc4-md5`, `aes-*-ctr`, `aes-*-cfb`, `chacha20-ietf`), `none` и `aes-192-gcm` (есть в sing-box) не
поддерживаются.

## Inbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `method` | строка | обязательно | Метод шифрования |
| `password` | строка | обязательно | Пароль; у многопользовательского 2022 — ключ сервера (iPSK) |
| `users` | список `{name, password}` | — | Многопользовательский режим: только методы 2022, `password` — ключ пользователя |
| `network` | `tcp`, `udp` или список | оба | Что принимать |

Сокетные настройки — блок [`listener`](../blocks/listen.md). Защита от повтора соли действует на
весь процесс. Блок [`mux`](../blocks/mux.md) включает приём sing-mux. Соединения
[UDP over TCP](../blocks/udp_over_tcp.md) inbound понимает всегда. Блоков `tls`, `transport` нет.

Не поддерживается: `destinations` (relay), `managed` — `not implemented yet`.

## Outbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `server` | `host:port` | обязательно | Адрес сервера |
| `method` | строка | обязательно | Метод |
| `password` | строка | обязательно | Пароль/ключ; для пользователя многопользовательского 2022 — `ключ_сервера:ключ_пользователя` |
| `network` | `tcp`, `udp` или список | оба | Что пропускать |
| `plugin` | `{<имя>: <опции>}` | — | Плагин SIP003, см. ниже |
| `udp_over_tcp` | блок | — | UDP внутри TCP-соединения, см. [udp_over_tcp](../blocks/udp_over_tcp.md) |

Блоки: [`dial`](../blocks/dial.md), [`mux`](../blocks/mux.md). UDP идёт отдельными
UDP-пакетами на сервер, с `udp_over_tcp` — внутри TCP.

### Плагины

Как в sing-box, плагины встроены: внешний процесс не запускается. Имя плагина — ключ, его
опции — строка SIP003 (`ключ=значение` через `;`, `\` экранирует).

| Плагин | Опции | Что делает |
|---|---|---|
| `obfs-local` (simple-obfs) | `obfs=http` (по умолчанию) или `tls`; `obfs-host=<имя>` | `http`: первые данные — тело запроса WebSocket-апгрейда; `tls`: в session ticket ClientHello, дальше — записи TLS |
| `v2ray-plugin` | `host` (по умолчанию `cloudfront.com`), `path` (`/`), `tls`, `cert=<путь>`, `certRaw=<PEM без рамки>`, `mux=0` | WebSocket, с `tls` — поверх TLS (SNI — `host`); поток — в одной сессии mux.cool, если не `mux=0` |

`v2ray-plugin` в режиме `mode=quic` и другие плагины — ошибка. Плагин несёт только TCP; UDP
идёт на тот же адрес сервера без него.

```yaml fragment
outbounds:
  ss-obfs:
    shadowsocks:
      server: ss.example.com:8388
      method: aes-256-gcm
      password: secret
      plugin:
        obfs-local: obfs=tls;obfs-host=www.bing.com
```

## Пример: многопользовательский сервер 2022

```yaml
inbounds:
  ss-in:
    shadowsocks:
      listen: ":8388"
      method: 2022-blake3-aes-128-gcm
      password: dPbOJ32Gm1iOmcGttUzeBQ==
      users:
        - name: alice
          password: qy/172bxofI6z6QyNVcOxQ==
outbounds:
  ss-out:
    shadowsocks:
      server: ss.example.com:8388
      method: 2022-blake3-aes-128-gcm
      password: dPbOJ32Gm1iOmcGttUzeBQ==:qy/172bxofI6z6QyNVcOxQ==
route:
  final:
    outbound: ss-out
```

Минимальный клиент:

```yaml
outbounds:
  ss:
    shadowsocks:
      server: ss.example.com:8388
      method: chacha20-ietf-poly1305
      password: secret
route:
  final:
    outbound: ss
```

Ключи в примерах — демонстрационные.

Описание модуля для разработчиков — [modules/shadowsocks](../../architecture/modules/shadowsocks.md).
