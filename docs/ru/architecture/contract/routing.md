[English](../../../architecture/contract/routing.md) | Русский

# Правила, rule-set'ы, условия, DNS

`Provide::Rules`, `Provide::RuleSets`, `Provide::Condition`, `Provide::Dns` —
`crates/api/src/module.rs`; трейты — `route.rs`, `rules.rs`, `adapter.rs`, `dns.rs` в
`crates/api/src`. Синглтоны: в сборке не больше одного каждого. Сейчас `Rules`, `RuleSets` —
модуль `router`, `Dns` — модуль `dns`. Без них ядро подставляет заглушки
([Экземпляр](../kernel/instance.md)).

## `Rules`

```rust
type RulesFactory = fn(sections: &Blocks, rule_sets: &HashMap<String, Arc<dyn RuleSet>>,
                       host: Option<&Arc<dyn Host>>) -> Result<Arc<dyn Rules>, String>;
```

Компилирует секцию `route.rules` (её же модуль и декодировал) с готовыми rule-set'ами. Трейт
`Rules`: `len`, `matches(index, metadata, why)`, `action(index)`, `describe(index)`,
`uses_rule_set(index, tag)` (для малого reload по обновлению rule-set'а), `needs(metadata)`
(что поискать до обхода: процесс, сосед, тип интерфейса), `dependencies()` (что нужно вообще —
ядро проверяет хост при сборке), `as_any`.

Обход правил — не часть модуля: `step` и `walk` в `crates/route-api/src/walk.rs`
одинаковы для диспетчера, reload и `explain`. Действия (`Action`): `Route`, `RouteOptions`,
`Bypass`, `Reject`, `Sniff`, `Resolve`, `HijackDns`; решение (`Decision`): `Default`,
`Outbound(tag)`, `Reject(method)`, `HijackDns`. Подробно — [Путь данных](../data-path.md).

## `RuleSets` и `RuleSet`

```rust
type RuleSetFactory = fn(tag: &str, blocks: &Blocks, outbounds: &Outbounds<'_>,
                         cx: &Context<'_>) -> Result<Arc<dyn RuleSet>, String>;
```

Строит rule-set из того, что декодировал источник (`Provide::RuleSet`,
[Секции](sections.md)). `outbounds` — для загрузки удалённого через `detour`.

Трейт `RuleSet`: `as_any` (роутер, который его построил, знает тип), `start(updated)` — довести
до актуального (I/O) и держать таким до `close`, вызывая `updated` после каждого изменения;
запускается на шарде; `close`; `attach_services` (кеш). Ядро передаёт в `updated` колбэк,
вызывающий `DispatchControl::rule_set_updated`.

## `Condition` — условия правил от других модулей

```rust
Provide::Condition(Entry { key, group, applies, decode, schema })
```

Вариант точки `conditions` модуля `router` ([Точки](points.md)): ключ в `match`, группа
(`Group`: `Each` — своё условие, которое должно совпасть; группы адресов/портов источника и
назначения — альтернативы внутри группы, как `ruleMatchState` sing-box), где допустимо
(`Place::Route`, `Place::Dns`), декодер значения в `Arc<dyn Condition>` и JSON Schema значения.

Трейт `Condition`: `matches(&Subject)` (метаданные соединения и/или DNS-запрос), `describe`,
`decide(&Probe)` — трёхзначное решение для анализа без соединения, `needs()`. Роутер находит
вклад через `ours_route_api::rules::entry(scope, key)`. Пример — `rule-process`
(`modules/routing/rule-process/src/lib.rs`).

## `Dns`

```rust
type DnsFactory = fn(sections: &Blocks, outbounds: &Outbounds<'_>,
                     rule_sets: &HashMap<String, Arc<dyn RuleSet>>, previous: Option<&Arc<dyn Dns>>,
                     plan: &Plan, context: &DnsContext) -> Result<Arc<dyn Dns>, String>;
```

Получает предыдущий `Dns` и [план](../kernel/plan.md) и сам решает, что переиспользовать
(серверы — компоненты `dns-server[tag]`, роутер DNS — `dns`). `DnsContext`: слабая ссылка на
`DnsCell`, `Host`, сервисы конфигурации.

Трейт `Dns`: `start()`; `lookup(domain, Lookup)` — для соединений и outbound'ов;
`exchange(query, metadata, udp)` — ответ на DNS-запрос из соединения (`hijack-dns`);
`fake_ip(ip)`, `reverse(ip)` — fake-ip и обратное сопоставление; `attach_services`;
`set_real_answers` — для `auto_nft`. Остальные модули видят DNS через `DnsCell`
([Типы времени выполнения](runtime-types.md)).
