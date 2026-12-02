[English](../../../../../usage/config/dns/upstreams/dot.md) | Русский

# `dot`

DNS over TLS.

Значение — адрес: `хост` или `хост:порт`, порт по умолчанию 853 (`dns.google`).

## Поля

Общие поля (`via`, `bootstrap`, `tls`, `dial`, `skip_adblock`) описаны в [Upstream'ах DNS](../upstreams.md#поля-рядом-с-видом).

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
