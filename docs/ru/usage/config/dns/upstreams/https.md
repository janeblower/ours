[English](../../../../../usage/config/dns/upstreams/https.md) | Русский

# `https`

DNS over HTTPS.

Значение — адрес: `хост` или `хост:порт`, порт по умолчанию 443 (`1.1.1.1`).

## Поля

| Поле | Смысл |
|---|---|
| `via` | Выход или группа, через которую идут запросы. Без него — напрямую |
| `bootstrap` | Чем резолвить имя самого сервера — см. [`bootstrap`](../upstreams.md#bootstrap) |
| `tls` | Настройки TLS — блок [tls](../../../blocks/tls.md) выхода |
| `dial` | Параметры сокета — блок [dial](../../../blocks/dial.md) (`interface`, `fwmark`, `connect_timeout`, …) |
| `path` | Путь запроса; по умолчанию `/dns-query` |
| `method` | `POST` (по умолчанию) или `GET` |
| `headers` | Дополнительные заголовки |
| `skip_adblock` | `true` — запросы к нему не фильтрует [`adblock`](../../adblock.md#где-adblock-не-применяется); поле есть, только если модуль в сборке |

Общие поля и `bootstrap` описаны в [Upstream'ах DNS](../upstreams.md).

## Пример

```yaml
dns:
  upstreams:
    main:
      https: 1.1.1.1
      tls:
        sni: cloudflare-dns.com
  final:
    upstream: main
```

Ключ сборки: `dns.https`, см. [Своя сборка](../../../build.md).
