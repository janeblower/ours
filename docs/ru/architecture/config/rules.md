[English](../../../architecture/config/rules.md) | Русский

# Правила

Код: `modules/routing/router/src/syntax.rs`, `crates/api/src/rules.rs`, `crates/route-api/src/rules.rs`,
`crates/config/src/lib.rs` (`fuse_options`), `crates/native-config/src/rules.rs`,
`modules/dns/dns/src/syntax.rs`, `modules/routing/rule-process/src/lib.rs`.

Правила маршрутизации (`route.rules`), DNS-правила (`dns.rules`) и правила rule-set'ов читает
модуль `router`; загрузчик только собирает список и запоминает позиции. Результат — типы
опций sing-box (`Rule`, `DNSRule`, `HeadlessRule`) с логикой `default`/`logical`.

## Форма правила

```yaml
- match: {domain_suffix: [example.com], process_name: [curl]}
  to: {group: main}            # или do: sniff | resolve | {options: {...}}
```

`route_rule`: ключи только `match`, `do`, `to` (`RULE_KEYS`); ровно одно из `do`/`to`.

- `to` — финальное действие: `outbound: x`/`group: x` (→ `route`), `block` или
  `block: drop|reply|default` (→ `reject`), `hijack-dns`, `bypass`. Голое имя outbound'а —
  ошибка с подсказкой (`` use `group: main` ``).
- `do` — промежуточное: `sniff` (`protocols` → `sniffer`), `resolve` (без `server`: upstream
  выбирают `dns.rules`), `options` (→ `route-options`). Опции читает `route_options` в
  `router/src/syntax.rs`: `override: host:port` (`split_address`), блоки `interfaces`
  (`INTERFACES`, как у `dial`), `udp` и `tls: {fragment, spoof}` — члены типа опций действия
  (их плоские имена sing-box отвергаются), `fallback_delay` — длительность, переводится в
  миллисекунды.
- `do: options` + следующее правило с тем же `match` и `to` — одно правило: опции маршрута
  прикладываются к `to` (`fuse_options`, сравнение `match` без позиций — `same`). Такое
  правило занимает два элемента списка; `Decoded::written` хранит спан первого.

## `match`

`conditions::<R>(scope, node)`:

- `any: [...]`, `all: [...]`, `not: {...}` — логика; рядом с ними других ключей нет; `not`
  инвертирует вложенное (`invert ^= true`). Поля sing-box `invert`, `type`, `mode`, `rules`,
  `action` в `match` — ошибки с подсказкой.
- `rule_set`, `geoip`, `geosite` — имена rule-sets, проверяются `Scope::has_rule_set`.
- `outbound` в DNS-правиле — имена/шаблоны через `Scope::select`; группа запрещена (она
  ничего не резолвит), `*` выбирает только outbounds. Если выбраны только серверы подписок и
  их сейчас нет — правило, которое не совпадает ни с чем (пустое с `invert`).
- ключ, который модуль добавил в точку `conditions` для этого места (`Place::Route` /
  `Place::Dns`), читает тот модуль;
- ключ модуля, не собранного в бинарник, — `` condition `x` is not built in (feature ...) ``;
- остальное — поля типа правила (`RawDefaultRule`, `RawDefaultDNSRule`,
  `DefaultHeadlessRule`), строго по именам.

## Условия как точка `conditions`

`router` открывает `Provide::Point("conditions")`; модуль добавляет условие
`Provide::Condition(Entry { key, group, applies, decode, schema })` — это расширение точки
`conditions` с ключом `key` (`Provide::extension`).

```rust
pub struct Entry {
    pub key: &'static str,          // имя в match
    pub group: Group,               // группа условий sing-box (ruleMatchState)
    pub applies: &'static [Place],  // Route, Dns
    pub decode: fn(&Node, &dyn Scope) -> Result<Arc<dyn Condition>>,
    pub schema: fn() -> Value,      // часть JSON Schema значения
}
```

`Condition` — `matches(&Subject)`, `describe`, `decide(&Probe) -> Truth` (решение до
процесса), `needs()` (что поднять до обхода правил). `group: Group::Each` — условие само по
себе; остальные группы — альтернативы внутри группы, как у sing-box.

Пример — модуль `rule-process` (`requires: ["router"]`): `process_name`, `process_path`,
`process_path_regex`, `user`, `user_id` и `package_name*` (только чтобы сказать, что это
Android). Маршрутизатор о них не знает; без модуля в сборке ключ получает «not built in».

## `Written` и `flat`

Условия модулей лежат в поле `extensions: Written` типа правила. `Written` хранит для каждого
условия ключ, узел как написан и скомпилированное условие с группой.

- Нативное чтение кладёт условие сразу прочитанным (`Written::push`).
- Чтение через `Decode` (JSON sing-box, тесты) кладёт только узлы; `Written::resolve(scope,
  place)` (через `Rule::resolve`) дочитывает их модулями до компиляции.
- `Encode` пишет условия без позиций, `PartialEq` сравнивает их по `same`: равенство правил
  не зависит от того, кто и как их прочитал.
- `flat(rule)` поднимает члены `extensions` на уровень остальных условий: в каноническом виде,
  `check --view` и дашборде условие модуля выглядит как обычное (`process_name` рядом с
  `domain_suffix`). Поэтому `extensions` как ключ `match` запрещён.

Правило без конфигурации (rule-set, тест) читается со `ours_route_api::rules::Detached(&[модули])`:
он знает расширения перечисленных модулей и не знает имён.

## `route.rules` целиком

Загрузчик (`rules::route`) собирает один список: правило-перехватчик `dns.listen` (если
есть), написанные правила, правило из `final`, если оно не outbound. `route_rules`
возвращает `Decoded::new(Vec<Rule>)` с `written`; секция объявлена с видом `Route`. По `written` загрузчик
вычисляет `Origin` каждого правила: позицию первого элемента и число элементов (2 для
`do: options` + `to`); правила загрузчика получают путь `dns.listen` или `route.final`.

`route.final` обязателен (`` route: `final` is required ``):

- `{outbound: x}` / `{group: x}` — имя проверяется в `Names` и передаётся ядру как
  `route.final`;
- `block` и `bypass` — загрузчик добавляет синтетический outbound (`block` или `direct` с именем
  `bypass`; если имя занято — `block-1`, `bypass-1`, …) и делает его `final`: то, что попадает в outbound по
  умолчанию, тоже отказывается или идёт напрямую;
- любое другое значение — последнее правило `{to: <значение>}` после написанных.

## `dns.rules`

DNS-модуль не зависит от формы `match` напрямую: маршрутизатор кладёт в точку `conditions`
под ключом `dns` функцию `dns_conditions` (`ReadConditions` из `crates/dns-types`), и DNS-модуль
получает её через `Scope::extension("conditions", "dns")`. Действия DNS-правил, upstreams и
порядок — в [dns](dns.md).

## Rule-sets

`remote`/`file`/`inline` — `Provide::RuleSet` маршрутизатора (`remote_rule_set`,
`file_rule_set`, `inline_rule_set`). `source_block` раскрывает блок источника: строка — это
`url`/`path`, карта — `url`/`path` и поля, которые есть только у этого источника (у `remote`:
`format`, `update`, `via`, `http_client`, `initial_path`; у `file`: `format`); те же поля рядом с
источником — ошибка «belongs inside the `remote` block». Нативные имена переводятся в sing-box
(`update` → `update_interval`, `via` → `download_detour`), `format` выводится
из расширения, `inline` — список `match` без действий (`HeadlessRule`). Каждый rule-set —
компонент `rule-set` (`Part`); удалённый без клиента и `via` использует HTTP-клиент по
умолчанию (`Part::defaults`).

См. также модули [router](../modules/router.md) и [rule-process](../modules/rule-process.md).
