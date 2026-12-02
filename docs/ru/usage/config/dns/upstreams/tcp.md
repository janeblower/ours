[English](../../../../../usage/config/dns/upstreams/tcp.md) | Русский

# `tcp`

Обычный DNS по TCP.

Значение — адрес: `хост` или `хост:порт`, порт по умолчанию 53 (`192.168.1.1`).

## Поля

| Поле | Смысл |
|---|---|
| `via` | Выход или группа, через которую идут запросы. Без него — напрямую |
| `bootstrap` | Чем резолвить имя самого сервера — см. [`bootstrap`](../upstreams.md#bootstrap) |
| `dial` | Параметры сокета — блок [dial](../../../blocks/dial.md) (`interface`, `fwmark`, `connect_timeout`, …) |
| `skip_adblock` | `true` — запросы к нему не фильтрует [`adblock`](../../adblock.md#где-adblock-не-применяется); поле есть, только если модуль в сборке |

Общие поля и `bootstrap` описаны в [Upstream'ах DNS](../upstreams.md).

## Пример

```yaml
dns:
  upstreams:
    main:
      tcp: 192.168.1.1
  final:
    upstream: main
```

Ключ сборки: `dns.tcp`, см. [Своя сборка](../../../build.md).
