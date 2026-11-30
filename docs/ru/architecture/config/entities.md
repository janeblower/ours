[English](../../../architecture/config/entities.md) | Русский

# Сущности

Код: `crates/native-config/src/entity.rs` (`inbound`, `outbound`, `group`, `split_entity`,
`merge`, `synthetic`), `crates/native-config/src/rules.rs` (`lower_rule_sets`),
`crates/config/src/blocks.rs` (`listener`, `dialer`).

Сущность — именованный объект списка: inbound, outbound, группа, rule-set. В `Config` она —
пара `(имя, Blocks)`: имя и декодированные блоки, один из которых — блок протокола.

## Форма

```yaml
outbounds:
  proxy:              # имя — ключ карты
    vless:            # блок протокола: ключ = тип
      server: ...
      tls: {...}      # блоки, которые берут не все типы, — внутри протокола
      transport: {ws: {...}}
    dial: {...}       # блоки сущности — рядом с протоколом
inbounds:
  in:
    socks:
      listen: ...     # адрес — в протоколе
    listener: {...}   # сокет входа — рядом, как dial у выхода
```

`split_entity` делит ключи сущности: всё, что не входит в `ENTITY_BLOCKS`, — кандидаты в
блок протокола; он должен быть ровно один. Затем он вынимает из блока протокола `tls`,
`transport`, `mux` (`PROTOCOL_BLOCKS`) и кладёт к блокам сущности; те же ключи на уровне сущности —
ошибка `` `tls` belongs inside the `vless` block ``. Без протокола или с двумя — `no protocol
block` / `one protocol block expected, found ...`. Полей `type` и `tag`
нет: тип — ключ блока, имя — ключ сущности.

## Блок протокола

Декодирует модуль типа: `Provide::Inbound { key, decode, build }` /
`Provide::Outbound { key, decode, build }`, вызов — `Decoders::decode_protocol(section, kind,
...)`. Неизвестный тип — `` unknown outbound type `x`; available: ... `` или «not built in».

Модули протоколов обычно используют помощники `ours_api::config`:

- `listener::<T>(node)` — для inbound: `listen: host:port` → `listen` + `listen_port`
  (`split_address`), ключ `multiplex` внутри протокола —
  ошибка «belongs in the `mux` block» (`refuse`); поля sing-box, которые заменили действия
  маршрута (`sniff*`, `domain_strategy`, `udp_disable_domain_unmapping`, `proxy_protocol*`), —
  ошибка «`x` is not an inbound field: …» с подсказкой (`LISTEN_REMOVED`);
- `listener_with_users::<T>(node)` — то же и вдобавок выносит `users` из холодной формы
  (`Decoded::cold`): смену пользователей inbound применяет без пересборки (`hot_changed`);
- `dialer::<T>(node)` — для outbound: `server: host:port`, `udp_over_tcp` включается
  присутствием (`enable`: вписывает `enabled: true`, явный `enabled` — ошибка), поля
  `DialerOptions` — ошибка «belongs in the `dial` block».

Оба декодируют в тип опций sing-box (`T`) с точными именами полей (`Decoded::of`).

Сокетные настройки входа — блок `listener` на уровне сущности. Загрузчик (`listener` в
`entity.rs`) отвергает сокетные поля в блоке протокола (`` `interface` belongs in the inbound's
`listener` block ``), раскрывает блок (`config::listener_block`: `interface`/`fwmark` →
`bind_interface`/`routing_mark`, `tcp`, `udp`) и дописывает результат к членам протокола до
декодирования: тип опций каждого протокола и так несёт `ListenOptions` sing-box, так что
декодеры протоколов о блоке не знают. Правила формы — [Вложенность и общие блоки](nesting.md).

Протокол, у которого есть поля, имеющие смысл только вместе, пишет свой декодер из частей:
`listener_members`/`dialer_members`, затем `ungroup(members, block, fields, shorthand)` —
раскрывает блок (`hop: {ports, interval}` у hysteria*, `encryption: {key, cipher}` у VLESS) в
плоские имена опций и отвергает плоские имена рядом (`` `hop_interval` is `hop.interval` ``);
`unkind(members, key)` — вид ключом (`obfs: {salamander: {password}}` → `{type: salamander, …}`);
`decode_members::<T>` и, для inbound, `hot_users`. Схему для них правят `schema::grouped` и
`schema::kinded`.

## Прочие блоки

| Блок | inbound | outbound | Как декодируется |
| --- | --- | --- | --- |
| `tls` | да | да | `decode_side("tls", "inbound"/"outbound")` |
| `transport` | да | да | вариант: `transport: {ws: ...}` → `decode("transport", "ws")` |
| `mux` | да | да | inbound — `decode_side("mux", "inbound")`; outbound — вариант `h2mux`/`smux`/`yamux` |
| `dial` | ошибка | да | `decode_side("dial", "outbound")`; `detour` проверяется в `Names` |
| `reload` | да | да | ядро, `ReloadPolicy`, всегда допустим |

Блок (кроме `reload`) принимается, только если тип его объявил:
`Provide::Blocks { section, key, blocks }`. Тип без объявления не берёт ни одного блока —
`` outbound `d`: `direct` takes no `transport` block ``. Подробно — [блоки](blocks.md).

## `outbounds.defaults`

Зарезервированное имя в `outbounds`. `merge(own, defaults, top)` до декодирования:

- на верхнем уровне сущности `dial` из `defaults` добавляется всем, прочие блоки — только тем
  outbound'ам, у которых этот блок уже есть;
- внутри блоков слияние по полям, вглубь по картам; своё значение побеждает.

`defaults` применяется и к серверам подписок (`Context::defaults`); к группам — нет
(`defaults` в `groups` — ошибка). Сущность записывается в `Context::written` уже
слитой — проверки модулей видят итог.

## Группы

Группа пишется в `groups` без блока протокола; загрузчик:

1. разрешает `members` (имена и `match: <шаблон>`) в список имён — см.
   [имена и ссылки](references.md);
2. проверяет `rank: {manual: {default: x}}` (`chosen_by_default`): сервер подписки, которого
   сейчас нет среди участников, заменяется первым участником с предупреждением;
3. для группы с участниками из подписок дописывает скрытое `allow_empty: true`
   (написанное пользователем `allow_empty` — ошибка);
4. собирает блок протокола `group: {members: [...], ...}` и отдаёт его модулю outbound-типа
   `group` (`Provide::Outbound { key: "group" }`, модуль [group](../modules/group.md));
   единственный допустимый блок — `reload`.

`group:` или `block:` как тип в `outbounds` — ошибка с подсказкой (`groups`, `to: block`).

## Rule-sets

`lower_rule_sets`: источник — ровно один из ключей `remote`, `file`, `inline`; загрузчик
дописывает `tag` и отдаёт узел `Decoders::decode_rule_set(source, ...)`
(`Provide::RuleSet { key, decode }`, модуль `router`). В `Config::rule_sets` сущность
получает `Blocks::of(kind, decoded)`, где `kind` — `remote`, `local` (для `file`) или
`inline`. Rule-set — сущность без своей фабрики: собирает их `Provide::RuleSets`.

## Сущности, которые добавляет не пользователь

- `synthetic(...)` — блок протокола без написанного узла: outbound `block` для
  `final: block`. Ядро так же делает умолчательный `direct` (`Instance`), вызывая
  `Decoders::decode("outbounds", "direct", ...)`.
- Сущности источников (`Provide::Source`): inbound'ы `dns.listen` ([dns](dns.md)), серверы и
  группы подписок ([подписки](subscriptions.md)). Они проходят те же `inbound`/`outbound`/
  `group`, что и написанные.

## Проверка без последствий

`entity::accepts` (через `Scope::accepts`) пробует понизить сущность и откатывает
`natives`/`written`: так источник заранее выбрасывает сервер, который не загрузится, вместо
того чтобы уронить всю конфигурацию.
