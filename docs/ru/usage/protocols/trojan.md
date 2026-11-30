[English](../../../usage/protocols/trojan.md) | Русский

# `trojan`

Trojan: клиент открывает TLS-соединение и первым делом пишет SHA-224 пароля (hex), команду и
адрес назначения; сервер ничего не отвечает и дальше пересылает поток. UDP идёт внутри того же
TCP-соединения: каждый пакет — адрес, длина, данные. Совместим с `trojan` sing-box и Xray.

TLS обязателен с обеих сторон (`tls is required`). Можно добавить транспорт
([ws](../transports/ws.md), [grpc](../transports/grpc.md), [http](../transports/http.md),
[httpupgrade](../transports/httpupgrade.md), [xhttp](../transports/xhttp.md)).

## Inbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `users` | список `{name, password}` | обязательно | Пароли пользователей; повтор пароля — ошибка |
| `fallbacks` | список | — | Куда отдать соединение, которое не Trojan: [fallbacks](#fallbacks) |

Сокетные настройки — блок [`listener`](../blocks/listen.md). Блоки: [`tls`](../blocks/tls.md)
(обязательно), [`transport`](../transports/README.md), [`mux`](../blocks/mux.md).

Мультиплексирование trojan-go (команда `0x7f`, сессия smux) inbound принимает всегда, как
sing-box, без блока `mux`.

Не поддерживается: мультиплексирование — блока `mux` нет, команда mux клиента отвергается.

### Fallbacks

Клиент, который пришёл не с Trojan, попадает на сайт за входом. Решает первое чтение после TLS,
как у sing-box: меньше 56 байт или ключ, которого нет у пользователей, — fallback; ошибка после
известного ключа — обычная ошибка. Для открытого в интернет входа основной режим —
`fallbacks` на настоящий веб-сервер или [REALITY](../blocks/reality.md): зонд видит живой сайт.
Без них вход отвечает сам, как Caddy без сайта для этого имени ([встроенный ответ](../blocks/tls.md#встроенный-ответ-чужому-клиенту)),
и при старте пишет об этом предупреждение. Список правил тот же, что у
[`vless`](vless.md#fallbacks) (`server`, `name`, `alpn`, `path`, `xver`), и выбор тот же:

```yaml fragment
inbounds:
  trojan-in:
    trojan:
      listen: :443
      users:
        - name: alice
          password: secret
      fallbacks:
        - server: 8080              # по умолчанию
        - alpn: h2
          server: 127.0.0.1:8081    # клиенты HTTP/2
      tls:
        alpn: [h2, http/1.1]
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem
```

`fallback` и `fallback_for_alpn` sing-box — ошибка с подсказкой, как записать их правилами:
`fallback` — правило без `alpn`, `fallback_for_alpn` — правила с `alpn`. Отличие: у sing-box
ALPN без своего правила закрывает соединение, здесь, как у Xray, оно идёт к правилу без `alpn`.

## Outbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `server` | `host:port` | обязательно | Адрес сервера |
| `password` | строка | обязательно | Пароль |
| `network` | `tcp`, `udp` или список | оба | Что пропускать |

Блоки: [`tls`](../blocks/tls.md) (обязательно; uTLS и фрагментация — по желанию),
[`transport`](../transports/README.md), [`mux`](../blocks/mux.md), [`dial`](../blocks/dial.md).

## Пример

Сервер за TLS с WebSocket:

```yaml
inbounds:
  trojan-in:
    trojan:
      listen: ":443"
      users:
        - name: alice
          password: secret
        - name: bob
          password: another-secret
      tls:
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem
      transport:
        ws:
          path: /tj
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
  trojan-out:
    trojan:
      server: trojan.example.com:443
      password: secret
      tls:
        sni: trojan.example.com
        utls:
          fingerprint: chrome
      transport:
        ws:
          path: /tj
route:
  final:
    outbound: trojan-out
```

Минимальный клиент — без `transport` и `utls`.

Описание модуля для разработчиков — `../../architecture/modules/trojan.md`.
