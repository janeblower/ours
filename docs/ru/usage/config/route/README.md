[English](../../../../usage/config/route/README.md) | Русский

# `route` — маршрутизация

Секция решает, куда идёт каждое соединение, принятое входом: в какой выход или группу, отказать
или передать встроенному DNS.

```yaml
groups:
  main:
    members: [proxy-de, direct]

rule_sets:
  ads:
    remote: https://example.org/ads.srs

route:
  rules:
    - do: sniff
    - match:
        protocol: dns
      to: hijack-dns
    - match:
        rule_set: ads
      to: block
    - match:
        domain_suffix: [lan, local]
      to:
        outbound: direct
  final:
    group: main
```

Порядок обработки: правила проверяются сверху вниз; правило с `do` выполняет промежуточное
действие и проверка идёт дальше, правило с `to` завершает маршрут. Если ни одно `to` не
сработало, действует `final`.

- [Правила](rules.md) — устройство правила: `match`, `do`, `to`, логика `any`, `all`, `not`.
- [Условия](conditions.md) — всё, что можно писать в `match`.
- [Действия](actions.md) — `to` и `do`: выходы, отказ, сниффинг, резолв, параметры соединения.
- [Rule-set'ы](../rule-sets.md) — наборы условий, на которые ссылается `rule_set`.

## `final`

Обязательное поле: что делать с соединением, которое не завершило ни одно правило. Принимает те же
значения, что `to` правила:

| `final` | Смысл |
|---|---|
| `outbound: <имя>` | В выход |
| `group: <имя>` | В группу |
| `block` | Отказать |
| `block: drop` / `block: reply` | Отказать указанным способом |
| `hijack-dns` | Ответить встроенным DNS |
| `bypass` | Мимо прокси; дошедшее до процесса уходит напрямую |

Выход или группа из `final` — ещё и выход по умолчанию: через него ходит всё, что соединяется без
маршрута, например загрузка rule-set'ов без `via`. `final: block` тоже отказывает и таким
соединениям. Для `final: bypass` загрузчик добавляет простой выход `direct` с именем `bypass`
(`bypass-1`, … если имя занято) и делает его выходом по умолчанию. Остальные значения работают
как последнее правило без условий.

## Прочие поля

| Поле | Смысл |
|---|---|
| `find_process` | Определять процесс-владельца каждого соединения, даже если ни одно правило этого не требует (видно в дашборде). Условия `process_*`, `package_*`, `user` ищут процесс и без этого флага |
| `find_neighbor` | То же для MAC-адреса и имени хоста источника (таблица соседей и аренда DHCP), которые нужны условиям `source_mac_address` и `source_hostname` |
| `dhcp_lease_files` | Файлы аренды DHCP для `find_neighbor` и `local`-upstream'а с `neighbor_domain`; по умолчанию — известные пути dnsmasq/odhcpd |
| `auto_detect_interface` | Следить за интерфейсом по умолчанию и привязывать исходящие сокеты к нему |
| `tcp_half_close_timeout` | Длительность, по умолчанию `60s`. Когда одна сторона TCP-соединения закончила передачу (FIN), другое направление продолжает пересылаться, но соединение закрывается, если по нему ничего не идёт дольше этого времени. Длинные молчаливые ответы на полузакрытый запрос (`ssh host cmd < /dev/null`) требуют большего значения, например `1h` |
| `dial` | Как по умолчанию дозваниваются все сокеты ядра — выходы, DNS-upstream'ы, загрузка rule-set'ов: `interface`, `fwmark` (у сокетов без своей метки), `interfaces` — блок `{strategy, type, fallback}` как [`dial.interfaces`](../../blocks/dial.md#interfaces), стратегия требует `auto_detect_interface` или `dial.interface`; `fallback_delay`; `tcp` — блок `{congestion}`, алгоритм управления перегрузкой для сокетов без своего ([`dial.tcp.congestion`](../../blocks/dial.md#tcpcongestion)). Приоритет: свой `dial` выхода, затем [`outbounds.defaults.dial`](../outbounds.md), затем `route.dial` |
| `default_http_client` | Имя клиента из [`http_clients`](../http-clients.md), через который скачиваются rule-set'ы без своего клиента |
| `override_android_vpn` | Принимается для совместимости; на Linux не действует, `check` предупреждает |

```yaml
route:
  final:
    outbound: direct
  auto_detect_interface: true
  dial:
    fwmark: 0xff
  find_process: true
```

## Чего в `route` нет

| Поле sing-box | Что вместо |
|---|---|
| `rule_set` | Секция верхнего уровня [`rule_sets`](../rule-sets.md) |
| `default_domain_resolver` | Правило `dns.rules` с `match: {outbound: "*"}` — [Резолверы для выходов](../dns/rules.md#резолверы-для-выходов) |
| `geoip`, `geosite` | Встроенной базы нет; условия `geoip`/`geosite` ссылаются на rule-set'ы, в том числе из `geosite.dat`/`geoip.dat` ([формат `dat`](../rule-sets.md#базы-v2rayxray-dat)) |

Такие поля — ошибка загрузки с подсказкой.

## Проверка маршрута

`ours explain` показывает, какие правила сработали бы для заданного соединения
([Командная строка](../../cli.md#explain)); в дашборде то же — «Проверка маршрута».
