[English](../../../usage/protocols/hysteria2.md) | Русский

# `hysteria2`

Hysteria 2 поверх QUIC: клиент проходит аутентификацию одним HTTP/3-запросом, дальше каждое
TCP-соединение — поток QUIC, UDP — датаграммы QUIC. Стороны договариваются о скорости: при
известных пропускных способностях работает Brutal-управление перегрузкой, иначе BBR. Посторонним
HTTP/3-запросам сервер отвечает маскировкой. Совместим с `hysteria2` sing-box и официальным
Hysteria 2.

TLS (блок [`tls`](../blocks/tls.md)) обязателен с обеих сторон, ALPN — `h3`. Общие поля
QUIC — [quic.md](../blocks/quic.md).

## Inbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `users` | список `{name, password}` | — | Пароли пользователей |
| `up_mbps`, `down_mbps` | число | `0` | Скорость сервера к клиенту и от клиента, Мбит/с; `0` — без предела (BBR) |
| `ignore_client_bandwidth` | bool | `false` | Не учитывать скорость, заявленную клиентом |
| `obfs` | блок `{salamander: {password}}` или `{gecko: {…}}` | — | Обфускация пакетов, см. [ниже](#обфускация); вид — ключ, поле `type` — ошибка |
| `masquerade` | блок или строка | ответ `404` | Что отвечать на посторонние HTTP/3-запросы |
| `bbr_profile` | `standard`, `conservative`, `aggressive` | `standard` | Настройка BBR, пока скорость не согласована, см. [ниже](#управление-перегрузкой) |
| `brutal_debug` | bool | `false` | Писать в журнал (уровень `debug`) долю подтверждённых пакетов Brutal |

Сокетные настройки — блок [`listener`](../blocks/listen.md) (сервер слушает UDP).

`masquerade` — одно из трёх:

```yaml
# фиксированный ответ
masquerade:
  type: string
  status_code: 200          # по умолчанию 200
  headers:
    content-type: text/html
  content: "<html>hello</html>"

# файлы каталога, как http.FileServer Go
masquerade:
  type: file
  directory: /var/www       # $VAR раскрываются; несуществующий каталог — ответы 404

# обратный прокси к сайту
masquerade:
  type: proxy
  url: https://www.example.com/
  rewrite_host: false       # true — Host сайта вместо того, что прислал клиент
```

Строка-URL — короткая форма: `masquerade: file:///var/www` — `type: file`,
`masquerade: https://…` — `type: proxy`.

`type: file` отдаёт файл, `index.html` каталога или список каталога; каталог без `/` в конце и
`…/index.html` перенаправляются (`301`). Поддержаны `Last-Modified`, `If-Modified-Since` и один
диапазон `Range`; несколько диапазонов дают весь файл. Тип содержимого — по расширению
(встроенная таблица Go) или по первым байтам.

`type: proxy` ходит к сайту напрямую, мимо маршрутизации, по HTTP/1.1, доверяя системным
корневым сертификатам. Путь и запрос клиента дописываются к `url`; заголовки соединения и
`X-Forwarded-*` отбрасываются. Тело запроса — до 16 МиБ. Сайт недоступен — `502`.

## Outbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `server` | `host:port` | обязательно | Адрес сервера; порт можно не писать при `hop` |
| `hop` | блок | — | Прыжки по портам (port hopping): `ports` — список `"порт"` или `"начало:конец"`; `interval` — как часто менять порт, по умолчанию `30s`, не меньше `5s`; `interval_max` — верхняя граница случайного интервала, по умолчанию = `interval`. Имена sing-box (`server_ports`, `hop_interval`) — ошибка с подсказкой |
| `password` | строка | обязательно | Пароль |
| `up_mbps`, `down_mbps` | число | `0` | Скорость клиента; `0` — BBR |
| `obfs` | блок `{salamander: {password}}` или `{gecko: {…}}` | — | Обфускация, как у сервера |
| `network` | `tcp`, `udp` или список | оба | Что пропускать |
| `bbr_profile` | `standard`, `conservative`, `aggressive` | `standard` | Как у сервера |
| `brutal_debug` | bool | `false` | Как у сервера |
| `disable_chrome_parrot` | bool | `false` | `true` — обычное рукопожатие QUIC (rustls) вместо похожего на Chrome |

Блоки: [`tls`](../blocks/tls.md) (обязательно), [`dial`](../blocks/dial.md).

## Рукопожатие как у Chrome

По умолчанию клиент начинает соединение так, как sing-box с `ChromeParrot` (QUIC-рукопожатие
Chrome):

- TLS ClientHello Chrome для QUIC: шифры `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`,
  `TLS_CHACHA20_POLY1305_SHA256` без GREASE; группы и доли ключей X25519MLKEM768 и X25519;
  ALPS (новый код) со списком ALPN; сжатие сертификата brotli; GREASE ECH; `trust_anchors`;
  пустой session ID; порядок расширений случайный в каждом соединении;
- параметры транспорта Chrome в случайном порядке: окна 6 МиБ на поток и 15 МиБ на
  соединение, 100/103 потока, тайм-аут простоя 30 с, `max_udp_payload_size` 1472, датаграммы
  до 65536, `version_information`, `google_connection_options` (`ORIG`) и GREASE-параметр;
- DCID первого пакета — 8 байт, свой CID — пустой, номера Initial — с 1, датаграммы — 1250 байт
  (1230 до сервера по IPv6);
- ClientHello в Initial перемешан, как это делает Chrome: голова и хвост — в первом пакете,
  CRYPTO порезан на куски, вперемешку с PING и PADDING; каждый пакет — в своей датаграмме.

Как и у эталона, эти значения заменяют окна, число потоков, тайм-аут простоя и
`initial_packet_size` из `quic`, а также версии, шифры и группы из `tls`; `alpn`,
`server_name`, `disable_sni`, проверка сертификата и клиентский сертификат действуют.
Резюмпции сессий и 0-RTT нет.

## Обфускация

`salamander: {password}` — каждый пакет XOR-ится ключом из пароля и случайной соли.

`gecko: {password, min_packet_size, max_packet_size}` — Salamander, вдобавок пакеты рукопожатия
(длинный заголовок QUIC) режутся на 2–8 кусков, каждый дополняется случайными байтами до
случайного размера из `[min_packet_size, max_packet_size]` и уходит отдельной датаграммой.
По умолчанию `512` и `1200`; допустимо `0 < min ≤ max ≤ 2048`. Размеры у сторон могут
различаться: получатель их не знает и не проверяет. Пароль у сторон — один.

```yaml
obfs:
  gecko:
    password: obfs-secret
    min_packet_size: 600
    max_packet_size: 1100
```

## Управление перегрузкой

Пока стороны не договорились о скорости (или одна из них не задала `up_mbps`/`down_mbps`),
работает BBR. `bbr_profile` меняет его усиления и длину разгона так же, как профили эталона:

| Профиль | Усиление разгона | Окно при разгоне | Окно потом | Раундов без роста до конца разгона |
|---|---|---|---|---|
| `standard` | 2.885 | 2.885 | 2.0 | 3 |
| `conservative` | 2.25 | 1.75 | 1.75 | 2 |
| `aggressive` | 3.0 | 2.25 | 2.5 | 4 |

Остальные ручки профилей эталона (учёт потерь при разгоне, агрегация ACK) у BBR quinn
отсутствуют. После согласования скорости работает Brutal; `brutal_debug: true` пишет раз в две
секунды строки `… [brutal] ACK rate: …` на уровне `debug`, как эталон.

## Не поддерживается

- `realm` (у обеих сторон) — `realm: not implemented`.

## Пример

```yaml
inbounds:
  hy2-in:
    hysteria2:
      listen: ":443"
      up_mbps: 500
      down_mbps: 500
      users:
        - name: alice
          password: secret
      obfs:
        salamander:
          password: obfs-secret
      masquerade:
        type: file
        directory: /var/www
      tls:
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem
outbounds:
  hy2-out:
    hysteria2:
      server: hy.example.com:443
      hop:
        ports: ["20000:20100"]
        interval: 30s
      password: secret
      up_mbps: 50
      down_mbps: 200
      obfs:
        salamander:
          password: obfs-secret
      tls:
        sni: hy.example.com
route:
  final:
    outbound: hy2-out
```

Описание модуля для разработчиков — `../../architecture/modules/hysteria2.md`.
