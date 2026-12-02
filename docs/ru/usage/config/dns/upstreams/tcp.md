[English](../../../../../usage/config/dns/upstreams/tcp.md) | Русский

# `tcp`

Обычный DNS по TCP.

Значение — адрес: `хост` или `хост:порт`, порт по умолчанию 53 (`192.168.1.1`).

## Поля

Общие поля (`via`, `bootstrap`, `dial`, `skip_adblock`) описаны в [Upstream'ах DNS](../upstreams.md#поля-рядом-с-видом).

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
