[English](../../../architecture/kernel/graph.md) | Русский

# Граф компонентов

`crates/kernel/src/graph.rs`, типы идентичности — `crates/api/src/component.rs`.

Компонент — то, что reload может оставить, пересобрать или удалить отдельно: inbound, outbound,
DNS-сервер, rule-set и т. п., плюс синглтоны для секций вокруг них. Граф строится из `Config`
и ничего не открывает; его же строит `check --diff`.

## Идентичность

`ComponentId { kind: ComponentKind, tag: String }`. Пустой `tag` — синглтон. Без тега компонент
получает индекс (`effective_tag`), как в sing-box. В выводе: `outbound[proxy]`, `route`.

`ComponentKind` (порядок влияет на сортировку в выводе): `Log`, `Ntp`, `Certificate`,
`Cache`, `NetworkNamespace`, `HttpClient`, `Outbound`, `Inbound`, `DnsServer`, `Dns`,
`RuleSet`, `Route` и `Other(name)` для вида, который модуль объявляет сам (`adblock`). Имена
(`ComponentKind::name`): `log`, `ntp`, `certificate`, `cache`, `network-namespace`,
`http-client`, `outbound`, `inbound`, `dns-server`, `dns`, `rule-set`, `route`.

## Откуда берутся компоненты

`Graph::build(config)`:

| Источник | Компонент | Его «опции» для отпечатка |
| --- | --- | --- |
| секции | по одному на `Part` из `Decoded::parts` | `part.cold` + члены других секций из `part.reads` |
| `config.outbounds` | `outbound[tag]` | тип, тег, `Blocks::cold()` |
| `config.inbounds` | `inbound[tag]` | то же |
| `config.rule_sets` | `rule-set[tag]` из parts модуля, иначе по блокам | как выше |
| ядро | `route` (всегда) | `RouteOptions` ядра (без правил) |
| ядро | `dns` (всегда) | `null` |

`Part` описывает модуль, владеющий секцией (`crates/api/src/config.rs`; со стороны загрузчика —
[Канонический вид и reload](../config/canonical.md)): `kind` (`ComponentKind`),
`name`, `cold`, ссылки, `defaults` (виды, чей компонент по умолчанию он использует), `reads`.
Хелперы `Decoded::whole(kind)` (секция — один компонент) и `Decoded::each(kind, name)` (каждый
элемент списка — компонент). Секция, которая является одним компонентом, объявляет вид в
`Provide::Section`, и `Decoders::decode_section` вызывает для неё `whole`: `log`, `certificate`,
`cache`, `ntp`, `adblock` и `route.rules` (`Route`). `http_clients`, `network_namespaces`
(`each`), DNS-серверы и DNS-роутер, rule-set'ы называют виды в своих частях.

Секции `route`, `reload`, `runtime` и `admin` вида не объявляют и компонентов не дают: смена
политики reload ничего не пересобирает.

Записи с одинаковым id сливаются: опции — в массив, ссылки и defaults — объединяются. Так
`route` ядра и `route` модуля `router` (правила) — один компонент.

## Отпечаток

`fingerprint` — хеш `ours_json::to_string_pretty` опций компонента. Опции — канонический вид
(`Decoded::canonical`), не исходный текст: одинаковые опции, записанные по-разному, дают один
отпечаток.

Для inbound/outbound берётся `Blocks::cold()` — блоки без того, что reload применяет на месте:
у блока с `cold = Some(Null)` («весь горячий», напр. блок `reload`) нет вклада, у блока с
`cold = Some(v)` вклад — `v`. Модуль протокола сам решает, что горячее (например, пользователи
inbound): такие изменения не меняют отпечаток, а применяются через `Inbound::hot_changed`
([Reload](reload.md)).

## Зависимости

Ссылки (`ours_codec::Reference { kind: RefKind, tag }`) собирают декодеры через `References`.
`RefKind` → `ComponentKind`: `Inbound`, `Outbound`, `DnsServer`, `RuleSet`, `NetworkNamespace`,
`HttpClient`. Для каждого компонента:

- ссылка, разрешившаяся в существующий компонент, — ребро `dependencies`;
- ссылка в никуда или на себя — в `unresolved` (ядро отвергает outbound с неразрешённой ссылкой
  на outbound — `check_outbound_dependencies` в `instance.rs`);
- `defaults` — ребро на компонент «по умолчанию» данного вида: названный секцией (для
  outbound — `route.final`, для прочих — `Decoded::defaults` секций), иначе первый по порядку;
- `implicit` — у `route` без `final` ребро на первый outbound.

`transitive_dependencies(id)` — все зависимости, прямые и косвенные; использует
[План](plan.md).

## Проверки на графе

`check_outbound_dependencies` (`crates/kernel/src/instance.rs`) после сборки outbound'ов:
неразрешённый `detour` outbound'а → ``outbound `y` names `x`, which is no outbound or group``;
неразрешённое имя inbound'а (условие `inbound` правила, `detour` inbound'а) →
``<компонент> names inbound `x`, which is not in the configuration``; цикл между outbound'ами →
`circular outbound dependency: a -> b -> a`. Обход итеративный, чтобы длинная цепочка detour из
конфигурации не переполнила стек.
