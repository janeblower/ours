[English](../../../../../usage/config/dns/upstreams/https.md) | Русский

# `https`

DNS over HTTPS.

Значение — адрес: `хост` или `хост:порт`, порт по умолчанию 443 (`1.1.1.1`).

## Поля

| Поле | Смысл |
|---|---|
| `path` | Путь запроса; по умолчанию `/dns-query` |
| `method` | `POST` (по умолчанию) или `GET` |
| `headers` | Дополнительные заголовки |

Общие поля (`via`, `bootstrap`, `tls`, `dial`, `skip_adblock`) описаны в [Upstream'ах DNS](../upstreams.md#поля-рядом-с-видом).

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
