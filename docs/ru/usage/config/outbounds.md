[English](../../../usage/config/outbounds.md) | Русский

# `outbounds` — выходы

Выход — способ установить исходящее соединение: напрямую или через прокси-сервер. Выход
описывает одно соединение; выбор между несколькими выходами — дело [групп](groups.md).

```yaml fragment
outbounds:
  direct:
    direct:
  proxy-de:
    vless:
      server: de.example.com:443
      uuid: bf000d23-0752-40b4-affe-68f7707a9661
      flow: xtls-rprx-vision
      tls:
        sni: www.example.com
        utls:
          fingerprint: chrome
        reality:
          public_key: jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0
          short_id: ab12
  wg-kernel:
    direct:
    dial:
      interface: wg0
```

Ключ — имя выхода. Под ним ровно один блок протокола и общие блоки.

## Протоколы

| Блок | Куда соединяет |
|---|---|
| `direct` | Напрямую |
| `socks`, `http` | Через SOCKS5/4 или HTTP-прокси |
| `shadowsocks`, `vless`, `trojan`, `anytls`, `shadowtls` | Через прокси-протокол поверх TCP |
| `hysteria`, `hysteria2`, `tuic` | Через прокси-протокол поверх QUIC |

Поля протоколов — [Протоколы](../protocols/README.md). Адрес сервера — одна строка
`server: хост:порт`.

Выхода `block` нет: отказ — действие маршрута [`to: block`](route/actions.md). Групп
(`selector`, `urltest` из sing-box) среди выходов тоже нет — они в секции [`groups`](groups.md).
Попытка написать `block:` или `group:` как протокол даёт ошибку с подсказкой.

## Общие блоки

| Блок | Протоколы |
|---|---|
| `dial` | все |
| `tls` | `http`, `vless`, `trojan`, `anytls`, `shadowtls`, `hysteria`, `hysteria2`, `tuic` |
| `transport` | `vless`, `trojan` |
| `mux` | `vless`, `trojan`, `shadowsocks` |
| `reload` | все |

Описания: [dial](../blocks/dial.md), [tls](../blocks/tls.md),
[транспорты](../transports/README.md), [mux](../blocks/mux.md), [reload](../blocks/reload.md).

`dial.detour` — имя выхода или группы, через которую идёт соединение до сервера (цепочка).

## Общие значения: `defaults`

`defaults` — зарезервированное имя в `outbounds`. Это не выход, а набор блоков, которые сливаются
с блоками каждого выхода:

```yaml fragment
outbounds:
  defaults:
    dial:
      interface: eth0
      connect_timeout: 5s
    tls:
      utls:
        fingerprint: firefox
  direct:
    direct:
  proxy-de:
    trojan:
      server: de.example.com:443
      password: secret
      tls:
        sni: de.example.com
```

- `dial` из `defaults` получает каждый выход.
- Остальные блоки (`tls`, `transport`, `mux`, блок протокола) — только выходы, у которых такой блок
  уже есть. `tls`, `transport` и `mux` в `defaults` пишутся на верхнем уровне (у `defaults` нет
  протокола) и сливаются с блоком внутри протокола выхода. В примере `utls` получит `proxy-de`, а `direct` останется без TLS.
- Слияние идёт по полям, на любую глубину; значение самого выхода побеждает.
- `defaults` действует и на серверы [подписок](subscriptions/README.md), но не на группы.

## Как выход узнаёт адрес сервера

Если `server` — доменное имя, оно резолвится встроенным DNS по правилам `dns.rules` с условием
`outbound` — см. [Резолверы для выходов](dns/rules.md#резолверы-для-выходов). Так все настройки
DNS остаются в секции `dns`. Полей `dial.domain_resolver` и `dial.domain_strategy` нет: загрузка
завершается ошибкой с указанием на `dns.rules`.

## Перезагрузка

Выход, настройки которого не изменились, при перезагрузке сохраняется вместе с открытыми через
него соединениями. Изменённый выход пересобирается; соединения через прежний по умолчанию
закрываются (TCP) или переводятся на новый (UDP) — см. [`reload`](reload.md).
