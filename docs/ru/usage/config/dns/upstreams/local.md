[English](../../../../../usage/config/dns/upstreams/local.md) | Русский

# `local`

Системный резолвер: `/etc/hosts`, затем серверы `/etc/resolv.conf`. Значение — блок настроек или
пусто. Запросы к link-local зонам (`.local`) уходят в [`mdns`](mdns.md).

## Поля

| Поле | Смысл |
|---|---|
| `prefer_go` | Принимается для совместимости; поведение не меняет, `check` предупреждает |
| `neighbor_domain` | Суффиксы вида `.lan`: имена клиентов из аренды DHCP (`route.dhcp_lease_files`) в этих зонах отвечаются их адресами. Значение без ведущей точки — ошибка |
| `skip_adblock` | `true` — запросы к нему не фильтрует [`adblock`](../../adblock.md#где-adblock-не-применяется); поле есть, только если модуль в сборке |

`via` и `dial` работают так же, как в [Upstream'ах DNS](../upstreams.md#поля-рядом-с-видом).

## Пример

```yaml
dns:
  upstreams:
    system:
      local:
        neighbor_domain: [.lan]
  final:
    upstream: system
```

Ключ сборки: `dns.local`, см. [Своя сборка](../../../build.md).
