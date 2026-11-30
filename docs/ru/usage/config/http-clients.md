[English](../../../usage/config/http-clients.md) | Русский

# `http_clients` — HTTP-клиенты

Именованные HTTP-клиенты, через которые скачиваются remote-[rule-set'ы](rule-sets.md). Нужны,
когда загрузке нужны свои заголовки, TLS-настройки или выход.

```yaml
http_clients:
  lists:
    detour: proxy
    headers:
      User-Agent: my-router
    tls:
      utls:
        fingerprint: chrome

rule_sets:
  ads:
    remote:
      url: https://example.org/ads.srs
      http_client: lists

route:
  final:
    outbound: direct
  default_http_client: lists
```

Ключ — имя клиента.

| Поле | Смысл |
|---|---|
| `detour` | Выход или группа, через которую идут запросы. Без него — выход из `route.final` |
| `headers` | Заголовки каждого запроса |
| `tls` | Настройки TLS для `https://` — блок [tls](../blocks/tls.md) выхода |
| `version` | Версия HTTP: `1`, `2`, `3`. Сейчас запросы всегда идут по HTTP/1.1: `2` и `3` откатываются на него |
| `disable_version_fallback` | Запретить откат версии. С `version` 2 или 3 такой клиент не загружается — HTTP/2 и HTTP/3 ещё не реализованы |
| `engine` | Только `go` (по умолчанию) |

Кто пользуется клиентом:

- rule-set с `http_client: <имя>`;
- все remote-rule-set'ы без своего клиента и `via`, если в `route` указан
  `default_http_client: <имя>`.

Клиент можно описать и прямо в rule-set'е: `http_client: {detour: proxy}`.

Других параметров соединения, кроме `detour` (интерфейс, метка и т. п.), у клиента пока нет:
конфигурация с ними не загружается.

[Подписки](subscriptions/README.md) скачиваются своим клиентом и `http_clients` не используют.
