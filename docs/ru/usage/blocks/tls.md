[English](../../../usage/blocks/tls.md) | Русский

# Блок `tls`

Включает TLS у inbound или outbound. Присутствие блока — уже «включено»; `enabled` писать
нельзя. Имя сервера — `sni` (не `server_name`: загрузчик это поле отвергает).

Какие протоколы принимают блок — в [таблице](README.md#какой-протокол-какие-блоки-принимает).
Протоколам `trojan` (inbound и outbound), `anytls` (outbound), `hysteria`, `hysteria2`, `tuic`
TLS обязателен. REALITY описан отдельно: [reality.md](reality.md).

## Outbound (клиент)

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `sni` | строка | адрес `server` | Имя сервера в ClientHello и для проверки сертификата |
| `disable_sni` | bool | `false` | Не посылать SNI; сертификат всё равно проверяется по имени |
| `insecure` | bool | `false` | Не проверять цепочку сертификата |
| `alpn` | строка или список | — | ALPN; при пустом поле транспорт подставляет свой (`h2` для gRPC и т. п.) |
| `min_version`, `max_version` | `"1.2"`, `"1.3"` | `1.2` … `1.3` | Диапазон версий; `1.0` и `1.1` — ошибка: TLS до 1.2 не поддерживается |
| `cipher_suites` | список | набор rustls | Наборы шифров TLS 1.2 по именам Go (`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, …); наборы TLS 1.3 включены всегда |
| `curve_preferences` | список | `X25519MLKEM768`, `X25519`, `P256`, `P384` | Группы обмена ключами по порядку; `P521` не поддерживается |
| `certificate`, `certificate_path` | PEM / путь | системное хранилище | Свои корневые сертификаты вместо хранилища |
| `certificate_public_key_sha256` | список base64 | — | Пиннинг открытого ключа; несовместим с `certificate*` |
| `certificate_sha256` | список hex | — | SHA-256 сертификата сервера (лист или издатель в цепочке) — Xray `pinnedPeerCertSha256` |
| `verify_names` | список | — | Имена, на которые может быть выписан сертификат, вместо `sni` — Xray `verifyPeerCertByName` |
| `client` | блок | — | Клиентский сертификат (mTLS), которым выход представляется серверу: `certificate` или `certificate_path` и `key` или `key_path` |
| `utls` | блок | — | Отпечаток ClientHello браузера, см. ниже |
| `fragment` | блок | — | Фрагментация ClientHello, см. ниже |
| `ktls` | блок | — | `tx`, `rx`: передать шифрование передачи/приёма ядру (kTLS, нестабильно), см. ниже |
| `handshake_timeout` | длительность | `15s` | Предел времени рукопожатия |
| `engine` | строка | — | Только для совместимости с sing-box: `go` или пусто; `apple`, `windows` — ошибка |
| `reality` | блок | — | [REALITY](reality.md) |

`verify_names` и `certificate_sha256` — расширения из Xray, в sing-box их нет.

По умолчанию, как Go в sing-box, клиент предлагает постквантовую гибридную группу
`X25519MLKEM768` и вместе с ней ключ X25519 — сервер без гибрида выбирает его без лишнего
круга рукопожатия; сервер предпочитает `X25519MLKEM768`. Явный `curve_preferences` задаёт и
набор, и порядок. На uTLS `curve_preferences` не влияет: группы задаёт отпечаток.

### `utls`

```yaml
tls:
  sni: example.com
  utls:
    fingerprint: chrome
```

`fingerprint`: `chrome` (по умолчанию, также `chrome_psk`, `chrome_pq` и прочие варианты
chrome — дают тот же отпечаток), `firefox`, `edge`, `safari`, `ios`, `qq`, `random` (один из
современных браузеров, выбирается раз на процесс), `randomized` (Chrome 133 или Chrome 131,
выбирается раз на процесс). `chrome`, `firefox`, `safari` и `randomized` предлагают `X25519MLKEM768`, который
требует сервер REALITY в Xray. `firefox` — Firefox 148, как в Xray (в sing-box — Firefox 120 без
постквантовой группы), со сжатием сертификата zlib, brotli и zstd. `360` и `android` предлагают
только TLS 1.2 и отвергаются. С `utls`
клиент говорит только TLS 1.3: `max_version` ниже `1.3` — ошибка.

#### Известные ограничения отпечатка

`fingerprint` повторяет ClientHello браузера байт в байт, но не делает соединение неотличимым от
браузера: после ClientHello поведение уже своё, а не браузерное.

- Только TLS 1.3. Если сервер выбрал 1.2, клиент отвечает alert `protocol_version`.
- Сессии возобновляются, как у браузера: тикет, выданный сервером (каждый — один раз), уходит в
  следующий hello к тому же имени как `pre_shared_key`, по-прежнему вместе с key share, и сервер
  тогда не шлёт сертификат. Early data нет. `firefox` не возобновляет: Firefox в uTLS не предлагает
  `psk_key_exchange_modes`; не возобновляют и REALITY, и ShadowTLS v3. `chrome_psk` и другие
  варианты с `psk` — псевдонимы `chrome`.
- Версии браузеров: Chrome 133, Edge 85, Safari 26.3, iOS 14, QQ 11.1 и Firefox 148; большинство
  из них в трафике уже редкость.
- Транспорты `ws` и `httpupgrade` под `utls` шлют `User-Agent` того же браузера той же версии;
  остальные заголовки запроса и их порядок не браузерные. `User-Agent` из `headers` главнее; без
  `utls` — `Go-http-client/1.1`.
- `randomized` выбирает раз на процесс Chrome 133 или 131. Порядок расширений и случайные значения
  меняются на каждом соединении, как у Chrome.
- Без `alpn` транспорт предлагает только свой протокол (`grpc` — `h2`, `ws` и `httpupgrade` —
  `http/1.1`); браузер всегда предлагает оба. Без транспорта (`trojan`, `vless` поверх одного TLS)
  предлагаются `h2, http/1.1` пресета, и сервер, выбравший `h2`, получает не HTTP/2 — как у
  sing-box.
- Пресеты Chrome объявляют ALPS для `h2`, даже когда ALPN предлагает только `http/1.1`.
- Ответ на ALPS идёт отдельной записью перед Finished.
- После HelloRetryRequest `cookie` стоит на случайном месте среди расширений, как его ставит uTLS,
  а не там, где у браузера.

### Фрагментация ClientHello

```yaml
tls:
  sni: example.com
  fragment:
    packet: true
    record: true
    fallback_delay: 500ms
```

`packet` делит первый ClientHello в случайной точке внутри SNI на две записи в сокет с паузой
`fallback_delay` между ними (по умолчанию `500ms`; TCP_NODELAY на время рукопожатия). `record`
переносит тот же ClientHello в две корректные TLS-записи. Вместе — две TLS-записи, отправленные
раздельно. Остальной трафик не меняется. Над QUIC (`hysteria*`, `tuic`) фрагментация —
ошибка.

### kTLS (нестабильно)

kTLS нестабилен и в обычную сборку не входит: собирается только с
`cargo build -p ours --release --features unstable-ktls`. Без неё `ktls` в конфиге — ошибка
загрузки, с ней — предупреждение при старте. Быстрее kTLS бывает редко: выиграть может только
`splice`-пересылка (прямой TCP, VLESS без транспорта).

`ktls: {tx: true, rx: true}` передаёт шифрование ядру Linux после рукопожатия (нужен модуль `tls`).
kTLS требует TLS 1.3; при рукопожатии на TLS 1.2 соединение завершается ошибкой. Над QUIC —
ошибка.

## Inbound (сервер)

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `certificate`, `certificate_path` | PEM / путь | обязательно (без REALITY) | Цепочка сертификатов; файл перечитывается при изменении |
| `key`, `key_path` | PEM / путь | обязательно (без REALITY) | Закрытый ключ |
| `insecure` | bool | `false` | Без `certificate` и `key` — выдавать самоподписанный сертификат (для тестов) |
| `sni` | строка | — | Имя сервера; для REALITY — имя, которое принимается |
| `alpn` | список | от транспорта; без него у входа со [встроенным ответом](#встроенный-ответ-чужому-клиенту) — `h2, http/1.1` | ALPN сервера; клиент без общего протокола не проходит рукопожатие, кроме предлагающего `http/1.1` серверу с `h2`: как в Go, он проходит без ALPN |
| `min_version`, `max_version`, `cipher_suites`, `curve_preferences` | | | Как у клиента |
| `client_auth` | блок | — | Проверка клиентских сертификатов, см. ниже |
| `ktls` | блок | — | kTLS, как у клиента |
| `handshake_timeout` | длительность | `15s` | Предел времени рукопожатия |
| `reality` | блок | — | [REALITY](reality.md) |

### Встроенный ответ чужому клиенту

Публичный сервер `trojan`, `vless` или `anytls` лучше всего прятать за REALITY или `fallbacks` на
настоящий веб-сервер: тогда активный зонд видит живой сайт. Встроенный ответ — запасной вариант,
когда ни того, ни другого нет. TLS-клиент, который не оказался клиентом входа, получает ответ
пустого сайта Caddy 2 (`200 OK`, `Server: Caddy`; `400` на не-HTTP).

Ждать запроса вход может не дольше `listener.first_request` (по умолчанию 60 с, как Caddy).
Поток транспорта (`ws`, `grpc`, `http` и т. п.), в котором отказал сам протокол, закрывается штатно
для транспорта: WebSocket close, END_STREAM. Вход с TLS на не-loopback адресе без `fallbacks` и
REALITY пишет при старте предупреждение. Точные ответы и их отличия от настоящего Caddy — в
[различиях](../../architecture/differences/protocols.md#ответ-чужому-клиенту-на-входах-с-tls).

### `client_auth`

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `mode` | строка | `no` | `no`, `request`, `require-any`, `verify-if-given`, `require-and-verify` |
| `certificate`, `certificate_path` | PEM / список путей | — | Корни для проверки клиентских сертификатов |
| `public_key_sha256` | список base64 | — | Пиннинг ключей клиентов |

Имена sing-box (`kernel_tx`, `record_fragment`, `client_key_path`, `client_authentication`, …) — ошибка с
подсказкой: ``tls: `kernel_tx` is `ktls.tx` ``.

## Не поддерживается

- `ech` (Encrypted Client Hello) — поле принимается схемой, но и клиент, и сервер с ним не
  запускаются: `tls.ech: not implemented yet`.
- `spoof: {sni, method}` — `tls.spoof: not implemented yet`.

## Пример: клиент

```yaml
outbounds:
  proxy:
    trojan:
      server: proxy.example.com:443
      password: secret
      tls:
        sni: proxy.example.com
        alpn: [h2, http/1.1]
        utls:
          fingerprint: firefox
        fragment:
          packet: true
route:
  final:
    outbound: proxy
```

## Пример: сервер с проверкой клиентов

```yaml
inbounds:
  trojan-in:
    trojan:
      listen: ":443"
      users:
        - name: alice
          password: secret
      tls:
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem
        min_version: "1.3"
        client_auth:
          mode: require-and-verify
          certificate_path: [/etc/ours/ca.pem]
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
```

Для разработчиков: [модуль `tls`](../../architecture/modules/tls.md).
