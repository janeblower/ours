[English](../../../usage/protocols/vless.md) | Русский

# `vless`

VLESS — лёгкий протокол Xray: UUID пользователя, команда и адрес назначения, затем поток без
собственного шифрования (шифрует TLS/REALITY или VLESS Encryption). Совместим с `vless`
sing-box и Xray, включая Vision, REALITY, XUDP, mux.cool и VLESS Encryption.

## Inbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `users` | список | обязательно, если нет `fallbacks` | Пользователи: `name`, `uuid` (обязательно), `flow`, `enabled`; явный пустой список `[]` никого не пускает |
| `users[].flow` | `""`, `xtls-rprx-vision` | `""` | Поток пользователя; клиент обязан прислать тот же |
| `users[].enabled` | bool | `true` | `false` — запись остаётся, имя и UUID заняты, но по ней никого не пускает |
| `decryption` | строка | `none` | Ключ [VLESS Encryption](#vless-encryption) сервера |
| `fallbacks` | список | — | Куда отдать соединение, которое не VLESS: [fallbacks](#fallbacks) |

Сокетные настройки — блок [`listener`](../blocks/listen.md). Блоки: [`tls`](../blocks/tls.md) (вкл.
[REALITY](../blocks/reality.md)), [`transport`](../transports/README.md),
[`mux`](../blocks/mux.md).

## Fallbacks

Клиент, который пришёл не с VLESS (браузер, сканер), попадает на сайт, за которым стоит вход, —
как `fallbacks` Xray. Решает первое чтение после TLS: меньше 18 байт, не та версия или UUID
неизвестного пользователя — это fallback; ошибка после известного UUID — обычная ошибка. Для
открытого в интернет входа основной режим — `fallbacks` на настоящий веб-сервер или
[REALITY](../blocks/reality.md). Без них вход с TLS отвечает сам, как Caddy без сайта для этого
имени ([встроенный ответ](../blocks/tls.md#встроенный-ответ-чужому-клиенту)), и при старте пишет
об этом предупреждение. Тот же
список и тот же выбор — у [`trojan`](trojan.md#fallbacks).

```yaml fragment
inbounds:
  vless-in:
    vless:
      listen: :443
      users:
        - name: alice
          uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      fallbacks:
        - server: 8080                    # всё прочее: сайт на 127.0.0.1:8080
        - alpn: h2
          server: 127.0.0.1:8081          # клиенты HTTP/2
        - path: /ws
          server: 127.0.0.1:8082          # запрос HTTP/1 к /ws (и /ws?…)
        - name: blog.example.com
          server: 127.0.0.1:8083
          xver: 2                         # заголовок PROXY v2 перед данными
      tls:
        sni: example.com
        alpn: [h2, http/1.1]
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem
```

| Поле правила | Значение |
|---|---|
| `server` | `host:port` или порт (тогда `127.0.0.1`) — куда отдать соединение; обязательно |
| `name` | Часть имени сервера (SNI), которое просил клиент; из подходящих берётся самое длинное |
| `alpn` | ALPN, о котором договорился TLS (сервер должен его предлагать в `tls.alpn`) |
| `path` | Путь запроса HTTP/1 (`/` и дальше), до `?` |
| `xver` | Версия заголовка PROXY перед данными: `0` — нет, `1` или `2` |

Правило выбирается по уровням, как у Xray: сначала имя (правила без `name` дополняют каждое имя),
затем ALPN (правила без `alpn` дополняют каждый ALPN), затем путь; на каждом уровне без
совпадения берётся правило, где поле не задано. Не нашлось и такого — соединение закрывается.
Соединение идёт через маршрутизацию, как у входа (`match: {inbound: vless-in}` его увидит), с
назначением `server`; в журнале — `fallback connection to <server>`.

Отличия от Xray: `server` — только адрес, не unix-сокет; ALPN под TLS 1.2 не виден (правила по
`alpn` не срабатывают); с `decryption` кроме `none` fallbacks — ошибка, как и в Xray.

## Outbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `server` | `host:port` | обязательно | Адрес сервера |
| `uuid` | строка | обязательно | UUID пользователя. Текст, который не является UUID, принимается как UUID версии 5 от него (как в Xray), с предупреждением в `check` и при запуске |
| `flow` | `""`, `xtls-rprx-vision` | `""` | Vision |
| `network` | `tcp`, `udp` или список | оба | Что пропускать |
| `packet_encoding` | `xudp`, `packetaddr`, `""` | `xudp` | Как передавать UDP, см. ниже |
| `encryption` | строка или блок | `none` | [VLESS Encryption](#vless-encryption) клиента: ключ строкой или блок `{key, cipher}`; `cipher` — `auto`, `aes-256-gcm`, `chacha20-poly1305`, по умолчанию `auto` (= AES-256-GCM). `encryption_cipher` рядом — ошибка |

Блоки: [`tls`](../blocks/tls.md), [`transport`](../transports/README.md),
[`mux`](../blocks/mux.md), [`dial`](../blocks/dial.md).

## Vision (`xtls-rprx-vision`)

Vision дополняет паддингом начало соединения и, когда внутри идёт TLS 1.3, перестаёт
шифровать уже зашифрованное: клиент и сервер переходят на прямую пересылку. Требования:

- соединение с сервером — TLS или REALITY без транспорта; с `transport` — ошибка
  `flow: Vision over transports is not supported` (кроме VLESS Encryption);
- на сервере `flow` пользователя совпадает с клиентским (`flow mismatch`);
- UDP с Vision идёт только через XUDP (по умолчанию так и есть); голый UDP-запрос Vision
  сервер отвергает.

## UDP, XUDP и mux

`packet_encoding` у outbound:

- `xudp` (по умолчанию) — UDP-сессии через mux.cool/XUDP Xray;
- `packetaddr` — способ V2Ray: адрес в каждом пакете;
- `""` (явно пустая строка) — простой VLESS UDP: одна сессия — один адрес назначения.

Inbound понимает все три без настройки. Кроме того, inbound всегда принимает
мультиплексирование Xray **mux.cool** (команда mux), а мультиплексирование sing-box
(**sing-mux**) — только при наличии блока [`mux`](../blocks/mux.md). Outbound с блоком `mux`
использует sing-mux, а с `mux: {xray: …}` — mux.cool, как outbound Xray с `mux.enabled`.

## VLESS Encryption

Постквантовое шифрование Xray (ML-KEM-768 + X25519) поверх VLESS — без TLS или вместе с ним
(с ним Vision работает и через транспорты). Строки ключей совместимы с Xray (`xray vlessenc`):

- сервер, `decryption`: `mlkem768x25519plus.<режим>.<время тикета>.<закрытые ключи>`, где
  время — `600s` или диапазон `300-600s`;
- клиент, `encryption`: `mlkem768x25519plus.<режим>.<0rtt|1rtt>.<открытые ключи>`.

Режим — `native`, `xorpub` или `random`, одинаковый у обеих сторон. Ключи — base64url: у
сервера закрытый X25519 (32 байта) или seed ML-KEM (64 байта), у клиента открытый X25519
(32 байта) или ключ ML-KEM (1184 байта); до 16 ключей через точку. Между временем/RTT и
ключами можно указать паддинг в формате Xray (`100-35-35`).

## Пример: REALITY + Vision

```yaml
inbounds:
  vless-in:
    vless:
      listen: ":443"
      users:
        - name: alice
          uuid: b831381d-6324-4d53-ad4f-8cda48b30811
          flow: xtls-rprx-vision
      tls:
        sni: www.example.com
        reality:
          handshake:
            server: www.example.com:443
          private_key: SNfL-4rkF6mCzsOtOyo5-4k9mPbc1ASydCIK69G5vXU
          short_id: ["0123456789abcdef"]
outbounds:
  vless-out:
    vless:
      server: de.example.com:443
      uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      flow: xtls-rprx-vision
      tls:
        sni: www.example.com
        utls:
          fingerprint: chrome
        reality:
          public_key: zEb3mQCQL9TQiNCyIDDPXYyJt1_ksA_WqsVztEINyV0
          short_id: "0123456789abcdef"
route:
  final:
    outbound: vless-out
```

## Пример: VLESS Encryption через XHTTP

```yaml
inbounds:
  vlessenc-in:
    vless:
      listen: ":8080"
      decryption: mlkem768x25519plus.native.600s.cPFroczkNtCI0p7LDgCeMmq_9SbUDyx2jRJadapwRFA
      users:
        - uuid: b831381d-6324-4d53-ad4f-8cda48b30811
          flow: xtls-rprx-vision
      transport:
        xhttp:
          path: /x
outbounds:
  vlessenc-out:
    vless:
      server: cdn.example.com:80
      uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      flow: xtls-rprx-vision
      encryption: mlkem768x25519plus.native.0rtt.dr0bPBjsO6yJD8rsajizkW11-PpxIprDIXSCf5r5t2A
      transport:
        xhttp:
          path: /x
          mode: stream-one
route:
  final:
    outbound: vlessenc-out
```

Минимальный клиент — `server`, `uuid` и блок `tls` с `sni`. Ключи в примерах —
демонстрационные.

Описание модуля для разработчиков — [modules/vless](../../architecture/modules/vless.md).
