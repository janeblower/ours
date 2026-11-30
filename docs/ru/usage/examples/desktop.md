[English](../../../usage/examples/desktop.md) | Русский

# Клиент с подпиской

Компьютер с локальным SOCKS5/HTTP-прокси: серверы берутся из подписки провайдера, самый быстрый
выбирается сам, а в дашборде можно переключиться на прямое соединение. Реклама по списку
отбрасывается, локальная сеть идёт напрямую.

## Конфигурация

```yaml
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080

outbounds:
  direct:
    direct:

subscriptions:
  provider:
    remote:
      url: https://panel.example.com/sub/abc
      update: 6h
    exclude: '(?i)expire|traffic'
    group:
      rank:
        delay:
          probe:
            interval: 5m

groups:
  proxy:
    members: [provider, direct]
    rank:
      manual:
        default: provider

rule_sets:
  ads:
    remote:
      url: https://example.org/ads.srs
      update: 24h
      via: proxy

route:
  rules:
    - match:
        rule_set: ads
      to: block
    - match:
        ip_is_private: true
      to:
        outbound: direct
  final:
    group: proxy

cache:
  path: ours-cache

admin:
  listen: 127.0.0.1:9090
```

- Подписка `provider` превращается в выходы `provider/<сервер>` и группу `provider`, которая
  выбирает сервер с наименьшей задержкой. Форматы, которые понимает загрузка (ссылки, Clash YAML,
  Xray JSON), — [Форматы подписок](../config/subscriptions/formats.md).
- `exclude` убирает служебные «серверы», которыми панели показывают срок и остаток трафика.
- `proxy` — ручной выбор между подпиской и прямым соединением; без выбора — подписка. `cache`
  запоминает выбор между перезапусками, а также последнюю загрузку подписки и rule-set'а: без
  сети при старте они берутся оттуда.
- `ads` скачивается через `proxy`, раз в сутки; `url` — любой rule-set в формате `.srs` sing-box
  или JSON ([Наборы условий](../config/rule-sets.md)).
- `admin` открывает дашборд на `127.0.0.1:9090`; адрес со случайным токеном входа печатается при
  старте ([Дашборд](../dashboard.md)).

## Запуск

```sh
ours run -c config.yaml
curl -x socks5h://127.0.0.1:1080 https://www.example.com/
```

В браузере или системе укажите прокси SOCKS5 `127.0.0.1:1080` (или HTTP на тот же порт).
С `socks5h` и в браузерах с «DNS через прокси» имена разрешает сервер, а не локальный DNS.

Если провайдер отдаёт подписку только «своим» клиентам, задайте его `User-Agent` в `headers`
([Подписки](../config/subscriptions/README.md#запрос-user-agent-и-x-hwid)). Проверить загрузку
без запуска: `ours check -c config.yaml --fetch`.

Если что-то не работает — [Неполадки](../troubleshooting.md).
