[English](../../../../../usage/config/dns/upstreams/quic.md) | Русский

# `quic`

DNS over QUIC.

Значение — адрес: `хост` или `хост:порт`, порт по умолчанию 853 (`dns.adguard-dns.com`).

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
      quic: dns.adguard-dns.com
      bootstrap: router
  final:
    upstream: main
```

Ключ сборки: `dns.quic`, см. [Своя сборка](../../../build.md).
