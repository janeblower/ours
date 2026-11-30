[English](../../../usage/protocols/block.md) | Русский

# `block`

Отказать соединению. В ours это **не outbound**, а действие маршрута: правило с
`to: block` или `route.final: block`. Outbound `block:` загрузчик отвергает:
`there is no block outbound: refuse with the route action to: block`.

Соединение, попавшее в `block`, закрывается без попытки подключиться к цели.

## Пример

```yaml
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080
outbounds:
  direct:
    direct:
route:
  rules:
    - match:
        domain_suffix: ads.example.org
      to: block
  final:
    outbound: direct
```

Запретить всё, что не разрешено правилами:

```yaml
outbounds:
  direct:
    direct:
route:
  rules:
    - match:
        domain_suffix: example.com
      to:
        outbound: direct
  final: block
```

Синтаксис правил — в [конфигурации](../config/README.md).

Отличие от sing-box: там `block` — outbound (`"type": "block"`), здесь — только действие
маршрута.
