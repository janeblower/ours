[English](../../../usage/protocols/anytls.md) | Русский

# `anytls`

AnyTLS: внутри TLS-соединения — SHA-256 пароля, затем сессия из кадрированных потоков с
паддингом, который скрывает характерные длины пакетов «TLS внутри TLS». Каждый поток начинается
с адреса назначения; UDP идёт как UDP-over-TCP v2 внутри потока. Совместим с `anytls`
sing-box (sing-anytls 0.0.11).

Клиент держит закончившиеся сессии и отдаёт следующему соединению самую свежую: в каждой
сессии одновременно один поток. Сервер принимает любое число потоков в сессии.

## Inbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `users` | список `{name, password}` | обязательно | Пользователи; явный пустой список `[]` никого не пускает |
| `padding_scheme` | строка или список строк | схема sing-anytls | Схема паддинга, которую сервер сообщает клиентам; строки — как в sing-box |

Схема по умолчанию:

```text
stop=8
0=30-30
1=100-400
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
3=9-9,500-1000
4=500-1000
5=500-1000
6=500-1000
7=500-1000
```

Сокетные настройки — блок [`listener`](../blocks/listen.md). Блок [`tls`](../blocks/tls.md) — обычно
обязателен на практике; без него вход работает поверх голого TCP. Клиент должен пройти
аутентификацию за 15 секунд.

`fallbacks` у входа нет. Пароль должен прийти в первом чтении после TLS; клиент без пароля или с
чужим паролем получает [встроенный ответ](../blocks/tls.md#встроенный-ответ-чужому-клиенту) —
как Caddy без сайта для этого имени. Для открытого в интернет входа надёжнее
[REALITY](../blocks/reality.md): зонд увидит настоящий сайт. Вход с TLS на не-loopback адресе без
REALITY при старте пишет об этом предупреждение.

## Outbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `server` | `host:port` | обязательно | Адрес сервера |
| `password` | строка | обязательно | Пароль |
| `idle_session` | блок | — | Простаивающие сессии: `check_interval` — как часто проверять (`30s`), `timeout` — через сколько простоя закрыть (`30s`), `min` — сколько держать всегда (`0`) |
| `client_metadata` | строка | — | Метаданные клиента, передаются серверу при открытии потока |

Значения таймаутов не больше 5 секунд заменяются на 30 секунд. Блок [`tls`](../blocks/tls.md)
обязателен (``a `tls` block is required``). Блок [`dial`](../blocks/dial.md) — без `tcp.fast_open`
(`tcp_fast_open is not supported with anytls outbound`).

## Пример

```yaml
inbounds:
  anytls-in:
    anytls:
      listen: ":443"
      users:
        - name: alice
          password: secret
      tls:
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem
outbounds:
  anytls-out:
    anytls:
      server: anytls.example.com:443
      password: secret
      tls:
        sni: anytls.example.com
        utls:
          fingerprint: chrome
      idle_session:
        timeout: 60s
        min: 2
route:
  final:
    outbound: anytls-out
```

Описание модуля для разработчиков — [modules/anytls](../../architecture/modules/anytls.md).
