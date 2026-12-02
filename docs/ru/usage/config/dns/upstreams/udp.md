[English](../../../../../usage/config/dns/upstreams/udp.md) | Русский

# `udp`

Обычный DNS по UDP.

Значение — адрес: `хост` или `хост:порт`, порт по умолчанию 53 (`192.168.1.1`).

## Поля

Общие поля (`via`, `bootstrap`, `dial`, `skip_adblock`) описаны в [Upstream'ах DNS](../upstreams.md#поля-рядом-с-видом).

## Пример

```yaml
dns:
  upstreams:
    main:
      udp: 192.168.1.1
  final:
    upstream: main
```

Ключ сборки: `dns.udp`, см. [Своя сборка](../../../build.md).
