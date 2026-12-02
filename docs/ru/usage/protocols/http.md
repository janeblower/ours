[English](../../../usage/protocols/http.md) | Русский

# `http`

HTTP-прокси. Совместим с `http` sing-box.

## Inbound

HTTP/1.x-прокси: туннели `CONNECT` и обычные (forward) запросы с абсолютным URI — такой
запрос переписывается для сервера назначения, маршрутизируется как соединение, ответ
возвращается клиенту; keep-alive между запросами сохраняется. Аутентификация — Basic.
UDP не принимает. Для HTTP и SOCKS на одном порту — [`mixed`](mixed.md).

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `users` | список `{username, password}` | — | Учётные записи; без списка вход открыт. Имя не повторяется: один пароль на имя |

Сокетные настройки — блок [`listener`](../blocks/listen.md). Принимает блок [`tls`](../blocks/tls.md) —
тогда это HTTPS-прокси.

Не поддерживается: `set_system_proxy`, `domain_resolver` — запуск завершается ошибкой
`not implemented yet`.

## Outbound

Клиент HTTP/1.1 `CONNECT` к вышестоящему прокси: на каждое соединение — новый `CONNECT`.
Только TCP; HTTP/2-прокси не подходит.

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `server` | `host:port` | обязательно | Адрес прокси |
| `username`, `password` | строка | — | Basic-аутентификация |
| `path` | строка | — | Путь запроса `CONNECT`; нельзя вместе с заголовком `Host` |
| `headers` | словарь | — | Дополнительные заголовки запроса |

Блоки: [`tls`](../blocks/tls.md) (HTTPS-прокси), [`dial`](../blocks/dial.md).

## Пример

```yaml
inbounds:
  http-in:
    http:
      listen: 127.0.0.1:8080
      users:
        - username: user
          password: pass
outbounds:
  upstream:
    http:
      server: proxy.example.com:3128
      username: corp
      password: secret
      headers:
        X-Client: ours
      tls:
        sni: proxy.example.com
route:
  final:
    outbound: upstream
```

Описание модуля для разработчиков — [modules/http](../../architecture/modules/http.md).
