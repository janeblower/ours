[English](../../../usage/protocols/direct.md) | Русский

# `direct`

## Outbound

Подключается к цели сам: разрешает домен через DNS (или берёт адреса, найденные действием
маршрута) и открывает TCP/UDP-сокет. Обычная цель для «без прокси».

Блок протокола пуст — `direct:` без полей. Всё о том, как открывать соединение, — в блоке
[`dial`](../blocks/dial.md): интерфейс, `fwmark`, исходный адрес, таймауты. `detour` у
`direct` запрещён.

| Поле | Значение |
|---|---|
| `override_address`, `override_port` | Удалены в sing-box 1.13 — ошибка загрузки; используйте параметры маршрута |
| `proxy_protocol` | Не поддерживается: ненулевое значение — ошибка |

Outbound `direct` без блока `dial` с `tproxy` и `auto_nft` считается «целью в ядро»: такой
трафик ядро может маршрутизировать само, не отдавая процессу (см. [tproxy](tproxy.md)).

## Inbound

Принимает TCP-соединения и UDP-пакеты на своём адресе и отправляет их на фиксированную цель
`override` (без него — на собственный адрес входа). Так делают простой
проброс порта или локальный DNS-вход.

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `network` | `tcp`, `udp` или список | оба | Что принимать |
| `override` | `host:port` | адрес входа | Цель; `":53"` — подменить только порт. Имена sing-box `override_address`, `override_port` — ошибка с подсказкой |

Сокетные настройки — блок [`listener`](../blocks/listen.md). Блоков `tls`, `transport` нет.

## Пример

Проброс UDP/53 на внешний резолвер и прямой выход через второй интерфейс:

```yaml
inbounds:
  dns-forward:
    direct:
      listen: 127.0.0.1:5353
      network: udp
      override: 1.1.1.1:53
outbounds:
  direct:
    direct:
  wan2:
    direct:
    dial:
      interface: eth0
      fwmark: 0x10
route:
  rules:
    - match:
        inbound: dns-forward
      to:
        outbound: wan2
  final:
    outbound: direct
```

Минимальный outbound:

```yaml
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
```

Описание модуля для разработчиков — `../../architecture/modules/direct.md`.
