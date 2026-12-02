[English](../../../architecture/kernel/instance.md) | Русский

# Экземпляр (`Instance`)

`crates/kernel/src/instance.rs`. `Instance` — работающая конфигурация: inbound'ы, outbound'ы,
rule-set'ы, правила, DNS, диспетчер между ними и юниты модулей. Шарды, на которых всё это
крутится, — отдельный [`Runtime`](runtime.md).

## Жизненный цикл

```text
Instance::new(config, modules)   — собрать всё, ничего не открывая
Instance::start(&runtime)        — rule-set'ы → DNS → outbound'ы → юниты → inbound'ы
Instance::reload(config, ..)     — см. reload.md
Instance::close(&runtime)        — inbound'ы (обратный порядок) → rule-set'ы → outbound'ы → юниты
```

`new` ничего не открывает, поэтому неудачная конфигурация оставляет систему как была. `check` без
`--diff` вызывает `Instance::check`: та же сборка с `Build::checking = true` — юниты не трогают
диск (модуль `cache` не открывает кэш-файл), и экземпляр сразу отбрасывается.

## `build()` — порядок сборки

Общая для `new`, `reload` и `preview_reload` функция `build(config, modules, previous, ...)`:

1. `reject_unimplemented` — `route.dial.interfaces.strategy`, отличная от стратегии по умолчанию,
   отвергается, если не задан `auto_detect_interface` или интерфейс по умолчанию; секция `ntp` без модуля — ошибка `Modules::section`.
2. `SystemHost::detect` (`ours_runtime::host`) из `route` (интерфейсы, поиск процессов/соседей), `Graph::build`,
   `Plan::between` с графом `previous` (пустой план без него).
3. `Services`: ядро кладёт `Arc<DialTable>` и `Arc<Extensions>`, затем каждый юнит в порядке
   модулей строит свою часть (`Unit::build`) и публикует сервисы — [Юниты](units.md).
4. `Context { default_mark, dns: &DnsCell, host, services }` — то, что видят фабрики.
5. Outbound'ы по порядку. Без outbound'ов в конфигурации добавляется неявный `direct` (как в
   sing-box). Неизменённый по плану берётся из `previous`; иначе — фабрика модуля по типу
   (ключ протокольного блока), и новый объект получает `inherit_selection` от старого (выбор
   селектора). Новые dialer’ы получают таблицу из сервисов и настройки хоста кандидата.
6. `check_outbound_dependencies` — висячие `detour` и циклы ([Граф](graph.md)).
7. Outbound по умолчанию: `route.final`, иначе первый.
8. Rule-set'ы: дубли тегов — ошибка; неизменённый — из `previous`, иначе фабрика `RuleSets`
   (или `no_rule_sets`) и `attach_services` сразу, чтобы он стартовал от сохранённого в кеше.
9. DNS: фабрика `Dns` (или `no_dns`) с outbound'ами, rule-set'ами, предыдущим `Dns`, планом и
   `DnsContext`; `route.default_domain_resolver` → `Resolver`.
10. Правила: при неизменённом `route` — из `previous`, иначе фабрика `Rules` (или `no_rules`).
    `host.probe(rules.dependencies())` — условие, которому нужен недоступный хосту механизм,
    отказывает при сборке, а не «никогда не совпадает». Каждый outbound из действий
    `route`/`bypass` должен существовать.
11. Inbound'ы: неизменённый — из `previous` с `validate_hot(blocks)`; иначе фабрика модуля и
    `Inbound::attach(cx, dial_table)`.
12. `Policies` (секция `reload` и блоки `reload` сущностей) и `Routing` для диспетчера.

Результат — `Built`: всё построенное плюс флаги «новый» у inbound'ов и rule-set'ов и
`stages` юнитов.

## `new`

После `build`: `attach_services` для DNS, outbound'ов и rule-set'ов, `DnsCell::set`,
`DialTable::set`, затем фабрика диспетчера получает `Routing` и `&mut Services` —
опубликованное ею (модуль `dispatch` кладёт `Arc<Tracker>` и `Arc<Dispatcher>`) хранится
отдельно (`published`) и живёт весь срок экземпляра. `Stage` юнитов откладываются до `start`.

## `start`

1. `start_rule_sets` — все rule-set'ы на первом шарде одновременно; ждёт, пока каждый будет
   актуален (загрузки и т. п.); `Updated`-колбэк вызывает `rule_set_updated` диспетчера.
2. `Dns::start`.
3. `Outbound::start` на первом шарде (фоновые задачи: пробы групп и т. п.).
4. `Stage::commit` отложенных частей юнитов на первом шарде — после DNS и до inbound'ов, как
   sing-box стартует сервисы: NTP-сервер может быть доменом, часы должны быть верны до всего
   остального.
5. Inbound'ы по порядку на каждом шарде (`Inbound::start`). Ошибка закрывает уже открытые
   inbound'ы, rule-set'ы и outbound'ы.

## Доступ извне

`dispatcher()`, `outbounds()`, `default_outbound()`, `rules()`, `dns()`, `dial_table()`,
`dns_cell()` и `service::<T>()` — сначала сервисы юнитов работающей конфигурации, затем
опубликованное диспетчером. Это читают `explain`, Admin API (`app/ui`) и `auto_nft`.

## Заглушки

Без модуля `router` ядро подставляет `no_rules` (конфигурация с `route.rules` → «route rules
are not built in») и `no_rule_sets`; без `dns` — `no_dns` (`crates/api/src/dns.rs`): DNS-серверы
и правила в конфигурации — ошибка, поиск имён возвращает ошибку.
