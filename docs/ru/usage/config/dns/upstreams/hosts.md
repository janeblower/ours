[English](../../../../../usage/config/dns/upstreams/hosts.md) | Русский

# `hosts`

Ответы из hosts-файлов и списка в конфигурации. Значение — блок настроек.

## Поля

| Поле | Смысл |
|---|---|
| `path` | Hosts-файлы; перечитываются при изменении. По умолчанию `/etc/hosts` |
| `predefined` | Карта «домен → адрес или список адресов» |
| `skip_adblock` | `true` — запросы к нему не фильтрует [`adblock`](../../adblock.md#где-adblock-не-применяется); поле есть, только если модуль в сборке |

## Пример

```yaml
dns:
  upstreams:
    lan-hosts:
      hosts:
        predefined:
          nas.lan: [192.168.1.10]
          printer.lan: 192.168.1.20
  final:
    upstream: lan-hosts
```

Ключ сборки: `dns.hosts`, см. [Своя сборка](../../../build.md).
