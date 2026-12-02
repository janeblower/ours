[English](../../../../../usage/config/dns/upstreams/mdns.md) | Русский

# `mdns`

Multicast DNS в локальной сети. Значение — блок настроек или пусто.

## Поля

| Поле | Смысл |
|---|---|
| `interface` | Интерфейсы для запросов; по умолчанию все подходящие |
| `skip_adblock` | `true` — запросы к нему не фильтрует [`adblock`](../../adblock.md#где-adblock-не-применяется); поле есть, только если модуль в сборке |

## Пример

```yaml
dns:
  upstreams:
    lan:
      mdns:
        interface: [eth0]
  final:
    upstream: lan
```

Ключ сборки: `dns.mdns`, см. [Своя сборка](../../../build.md).
