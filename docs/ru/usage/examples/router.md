[English](../../../usage/examples/router.md) | Русский

# Роутер

Роутер (OpenWrt или любой Linux, через который ходит LAN) отправляет трафик устройств сети через
серверы подписки, без настройки самих устройств. Сайты из своего списка, локальная сеть и всё,
что правила отправляют напрямую, идут мимо процесса прямо через ядро.

Как это устроено:

- вход [`tproxy`](../protocols/tproxy.md) с `auto_nft` сам ставит таблицу nftables и policy
  routing: перехватывается только то, что правила могут отправить не напрямую;
- DNS устройств перехватывается на встроенный DNS-сервер; домены, которые пойдут через прокси,
  получают [fakeip](../config/dns/fakeip.md), поэтому прокси-сервер видит домен, а не адрес;
- серверы берутся из [подписки](../config/subscriptions/README.md), группа подписки выбирает
  самый быстрый.

Нужны модули ядра `nft_tproxy`, `nf_tproxy_ipv4`, `nf_tproxy_ipv6`, `nft_fib_inet`,
`nf_conntrack_netlink` (в OpenWrt — пакеты `kmod-nft-tproxy`, `kmod-nft-fib`,
`kmod-nf-conntrack-netlink`) и запуск от root. Бинарь для роутера — статический
musl ([Установка](../install.md#сборка)).

## Конфигурация

```yaml
inbounds:
  lan:
    tproxy:
      listen: ":7895"
      auto_nft:
        interfaces: [br-lan]
        router: true
        dns: true

outbounds:
  direct:
    direct:

subscriptions:
  provider:
    remote:
      url: https://panel.example.com/sub/abc
      update: 6h
    group:
      rank:
        delay:
          probe:
            interval: 5m

rule_sets:
  domestic:
    inline:
      - domain_suffix: [ru, su, рф]

dns:
  listen: ":53"
  upstreams:
    isp:
      udp: 77.88.8.8
    remote:
      https: 1.1.1.1
      via: provider
  fakeip:
    inet4: 198.18.0.0/15
  rules:
    - match:
        rule_set: domestic
      to:
        upstream: isp
    - match:
        query_type: [A, AAAA]
      do: fakeip
  final:
    upstream: remote

route:
  rules:
    - match:
        ip_is_private: true
      to:
        outbound: direct
    - match:
        rule_set: domestic
      to:
        outbound: direct
  final:
    group: provider
```

- `interfaces: [br-lan]` — интерфейс LAN; в OpenWrt это `br-lan`, на другом Linux — имя моста
  или порта, к которому подключены устройства.
- `router: true` — то же и для соединений самого роутера; `dns: true` — DNS-запросы устройств на
  порт 53 уходят на `dns.listen`. Если на роутере уже работает dnsmasq на порту 53, либо
  перенесите его на другой порт, либо уберите `dns: true`, поставьте `dns.listen` на
  `127.0.0.1:5353` и укажите этот адрес upstream'ом dnsmasq.
- `domestic` — свои сайты: их DNS спрашивается у провайдера (`isp`), а соединения идут напрямую
  через ядро, без процесса. Вместо `inline` подойдёт загружаемый rule-set
  ([Наборы условий](../config/rule-sets.md)).
- Остальные домены получают fakeip, их соединения идут в группу `provider`. Запросы к `remote`
  идут через ту же подписку, чтобы провайдер не видел, какие домены спрашиваются.

Соединения по адресу без DNS-запроса (программы со своим списком IP) при `capture: rules` по
умолчанию идут напрямую: перехватываются только fakeip и адреса из правил, ведущих не напрямую.
Чтобы через прокси шло всё, кроме явно прямого, — `capture: all` в `auto_nft`.

`ours check` для этой конфигурации предупреждает, что подписка ещё не загружена и группа
`provider` пуста: серверы появятся после первой загрузки при `ours run`.

## Запуск

```sh
ours check -c /etc/ours/config.yaml
ours run -c /etc/ours/config.yaml
```

В OpenWrt — службой procd или через `/etc/rc.local`; на Linux с systemd — unit из
[Установки](../install.md#запуск-как-служба). Важно, чтобы после аварийного завершения
выполнялся [`ours clean`](../cli.md#clean): иначе правила перехвата остаются и LAN остаётся без
сети до следующего запуска.

Проверка с устройства в LAN: открыть любой сайт; в журнале роутера появится соединение через
`provider/<сервер>`. Какое правило выбрало выход, показывает
[`ours explain`](../cli.md#explain):

```sh
ours explain -c /etc/ours/config.yaml --inbound lan --destination example.com:443 --domain example.com
```

Если что-то не работает — [Неполадки](../troubleshooting.md).
