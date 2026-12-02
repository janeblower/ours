[English](../../../../../usage/config/dns/upstreams/dot.md) | Русский

# `dot`

DNS over TLS. Вид называется `dot`, потому что `tls` — блок настроек TLS рядом с ним.

Значение — адрес: `хост` или `хост:порт`, порт по умолчанию 853 (`dns.google`).

## Поля

| Поле | Смысл |
|---|---|
| `via` | Выход или группа, через которую идут запросы. Без него — напрямую |
| `bootstrap` | Чем резолвить имя самого сервера — см. [`bootstrap`](../upstreams.md#bootstrap) |
| `tls` | Настройки TLS — блок [tls](../../../blocks/tls.md) выхода |
| `dial` | Параметры сокета — блок [dial](../../../blocks/dial.md) (`interface`, `fwmark`, `connect_timeout`, …) |
| `skip_adblock` | `true` — запросы к нему не фильтрует [`adblock`](../../adblock.md#где-adblock-не-применяется); поле есть, только если модуль в сборке |

Общие поля и `bootstrap` описаны в [Upstream'ах DNS](../upstreams.md).

## Пример

```yaml
dns:
  upstreams:
    router:
      udp: 192.168.1.1
    main:
      dot: dns.google
      bootstrap: router
  final:
    upstream: main
```

Ключ сборки: `dns.tls`, см. [Своя сборка](../../../build.md).
