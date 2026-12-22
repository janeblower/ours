[English](../../usage/migration.md) | Русский

# Переход с sing-box и между версиями формата

ours говорит на тех же протоколах, что sing-box, и совместим с ним по сети, но формат
конфигурации у него свой: YAML, отличается от формата конфигурации sing-box. JSON-файл sing-box
не читается и не конвертируется; конфигурацию нужно переписать. Эта страница — что во что
переходит.

Если дать ours файл sing-box, `ours check` ответит одной строкой со ссылкой сюда:

```text
FATAL config.json: this is a configuration in another format: this one is YAML, with inbounds and
outbounds as mappings by name and the protocol as the key of its block; see docs/usage/migration.md
```

Так же отвечают и отдельные конструкции чужого формата в YAML: `type` и `tag` у входа или выхода,
`action` и `outbound` в правиле, список вместо карты в `inbounds`/`outbounds`.

## Соответствия

| sing-box | ours |
|---|---|
| Файл JSON | Файл YAML (`.yaml`, `.yml`); [правила записи](config/README.md#правила-записи) |
| `inbounds`, `outbounds` — списки с `tag` | Карты «имя → описание»: имя — ключ, `tag` — ошибка |
| `"type": "vless"` | Ключ блока протокола: `proxy: {vless: {…}}` |
| `server` + `server_port`, `listen` + `listen_port` | Одна строка `host:port`: `server: de.example.com:443`, `listen: 127.0.0.1:1080` |
| `"listen": "::"` | `listen: :1080` — все адреса |
| `bind_interface`, `routing_mark`, `tcp_fast_open` у входа | Блок [`listener`](blocks/listen.md) рядом с блоком протокола |
| `"udp_timeout": 300` (секунды) | `listener: {udp: {timeout: 5m}}` — у длительности всегда есть единица |
| Поля dial у выхода (`detour`, `bind_interface`, `routing_mark`, `connect_timeout`, …) | Блок [`dial`](blocks/dial.md): `interface`, `fwmark`, `detour` |
| `tls.server_name` | `tls.sni`; `tls`, `transport`, `multiplex` пишутся внутри блока протокола, `multiplex` — это `mux` |
| `transport: {"type": "ws", …}` | `transport: {ws: {…}}` — вид тоже ключ |
| Выходы `selector`, `urltest` | Секция [`groups`](config/groups.md): `members` и `rank` (`manual`, `delay`, …) |
| Выход `block`, действие `reject` | Действие `to: block`; выхода `block` нет |
| Правило: условия, `action`, `outbound` в одном объекте | `match: {условия}` и ровно одно из `to` / `do` ([правила](config/route/rules.md)) |
| `"action": "route", "outbound": "proxy"` | `to: {outbound: proxy}`; группа — `to: {group: main}` |
| `type: logical`, `mode`, `rules`, `invert` | `match: {all: […]}`, `match: {any: […]}`, `match: {not: …}` |
| `route.final: "proxy"`, иначе первый выход | `route.final: {outbound: proxy}` — обязателен |
| `route.rule_set` | Секция [`rule_sets`](config/rule-sets.md) |
| `route.default_domain_resolver` | Правило `dns.rules` с `match: {outbound: "*"}` — [Резолверы для выходов](config/dns/rules.md#резолверы-для-выходов) |
| `route.geoip`, `route.geosite` | Встроенной базы нет; условия `geoip`/`geosite` ссылаются на rule-set'ы, в том числе из `geosite.dat`/`geoip.dat` ([формат `dat`](config/rule-sets.md#базы-v2rayxray-dat)) |
| `dns.servers` списком, `type: tls` | `dns.upstreams` картой по именам, вид `dot` ([DNS](config/dns/README.md)) |
| `clash_api`, `v2ray_api` | Свой Admin API и [дашборд](dashboard.md) |

Чего нет в sing-box: [подписки](config/subscriptions/README.md) (`subscriptions`),
`outbounds.defaults` для общих значений выходов, перехват `tproxy` + `auto_nft`.

## Одна конфигурация в двух форматах

Клиент: SOCKS/HTTP на `127.0.0.1:1080`, VLESS с TLS, домены `example.org` — напрямую,
реклама — отказ.

sing-box:

```json
{
  "inbounds": [
    {"type": "mixed", "tag": "local", "listen": "127.0.0.1", "listen_port": 1080}
  ],
  "outbounds": [
    {"type": "vless", "tag": "proxy", "server": "de.example.com", "server_port": 443,
     "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811",
     "tls": {"enabled": true, "server_name": "de.example.com"}},
    {"type": "direct", "tag": "direct"}
  ],
  "route": {
    "rules": [
      {"domain_suffix": ["example.org"], "action": "route", "outbound": "direct"},
      {"domain_keyword": ["ads"], "action": "reject"}
    ],
    "final": "proxy"
  }
}
```

ours:

```yaml
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080

outbounds:
  proxy:
    vless:
      server: de.example.com:443
      uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      tls:
        sni: de.example.com
  direct:
    direct:

route:
  rules:
    - match:
        domain_suffix: example.org
      to:
        outbound: direct
    - match:
        domain_keyword: ads
      to: block
  final:
    outbound: proxy
```

## Где ours строже

`sing-box check` пропускает такие конфигурации, а запуск даёт неработающий вход или выход. ours
отказывает при загрузке, с позицией:

| Что | Ошибка |
|---|---|
| Выход без `server` (`vless`, `trojan`, `shadowsocks`, `socks`, `http`, …) | ``outbound: `server` is required`` |
| `server` без порта | ``server: `de.example.com` has no port`` (у `hysteria`/`hysteria2` вместо порта может быть `hop.ports`) |
| Вход без `listen` | ``inbound: `listen` is required``. У sing-box вход без адреса слушает случайный порт |
| `listen` без порта | ``listen: `127.0.0.1` has no port``. Случайный порт — явно: `listen: 127.0.0.1:0` |
| Вход `vless`, `anytls` без `users` (и без `fallbacks`) | ``inbound: `users` is required``: такой вход отказывает всем клиентам |
| Два входа на одном адресе и порту (TCP с TCP, UDP с UDP) | ``inbound `b` listens on port 1080 (tcp) as inbound `a` does`` |

Порт, занятый другим процессом (в том числе вторым экземпляром ours), — ошибка запуска:
``listen 127.0.0.1:1080 (tcp): address already in use by another process or inbound``.

Мягче, как в sing-box, оставлено одно: `uuid`, который не является UUID, принимается и
превращается в UUID версии 5 от текста (так делают sing-box и Xray). `check` и запуск
предупреждают об этом: ``uuid is not a UUID; the name-based UUID made of it is used``.

## Версия формата и переименования

У формата ours есть номер версии — поле верхнего уровня `version` (сейчас `1`, без поля файл
читается как версия `1`; см. [Конфигурация](config/README.md#версия-формата)). Правила
совместимости:

- Файл версии новее, чем понимает сборка, не загружается: ``configuration format version N is
  newer than this build reads (1): update ours``. Сначала обновить ours, потом файл.
- Файл прежней версии читается: при загрузке он приводится к текущей, а `check` и запуск
  предупреждают о каждом переписанном месте. Сам файл не меняется — его стоит поправить по
  тексту предупреждения.
- Переименование внутри версии работает так же: старое имя читается с предупреждением, новое и
  старое сразу — ошибка.
- То, что выпуск перестал читать, отмечено в [CHANGELOG](../../../CHANGELOG.md) словом **Breaking**,
  с указанием, что писать вместо. Установщик проверяет файл новым бинарём до замены старого;
  вручную: `ours check -c <файл>`.

| Было | Стало | Статус |
|---|---|---|
| `experimental.cache_file: {…}` | [`cache: {…}`](config/cache.md) на верхнем уровне | пока читается |
| `session_per_shard`, `share_session` транспортов `http` и `grpc` | `session_mode: per_shard`, `session_mode: shared` | с 0.2.0 читается, но не действует |
| `experimental.clash_api`, `experimental.v2ray_api` | Нет; [Admin API и дашборд](dashboard.md) | всегда ошибка |

Было:

```yaml
experimental:
  cache_file:
    path: ours-cache
    store: [fakeip]
```

Стало:

```yaml
cache:
  path: ours-cache
  store: [fakeip]
```
