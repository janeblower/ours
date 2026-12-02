[English](../../../../../usage/config/dns/upstreams/quic.md) | Русский

# `quic`

DNS over QUIC.

Значение — адрес: `хост` или `хост:порт`, порт по умолчанию 853 (`dns.adguard-dns.com`).

## Поля

Общие поля (`via`, `bootstrap`, `tls`, `dial`, `skip_adblock`) описаны в [Upstream'ах DNS](../upstreams.md#поля-рядом-с-видом).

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
