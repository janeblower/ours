[English](../../../architecture/kernel/units.md) | Русский

# Юниты и реестр сервисов

Контракт — `crates/api/src/module.rs` (`Unit`, `Stage`, `Build`, `Done`) и
`crates/api/src/services.rs` (`Services`); использование — `build()` и `Instance` в
`crates/kernel/src/instance.rs`.

## Зачем юниты

Компоненты конфигурации (inbound, outbound, rule-set) пересоздаются при reload. Но у части
модулей есть состояние, которое должно жить дольше одной конфигурации: хранилище сертификатов,
следящее за файлами; кеш-файл; NTP-клиент со смещением часов. Это часть модуля «на весь срок
экземпляра» — юнит (`Provide::Unit(UnitFactory)`).

## Жизненный цикл

```text
Instance::new           modules.units()          — по экземпляру на Provide::Unit, один раз
каждый build()          unit.build(&mut Build)   — в порядке модулей; публикует сервисы,
                                                    возвращает Box<dyn Stage>
start / reload          stage.commit()           — на первом шарде
Instance::close         unit.close()             — в обратном порядке
```

- `Unit::build` строит часть конфигурации **до** компонентов и не открывает ничего, что
  пришлось бы откатывать при неудачном reload. Сервисы, которые ей нужны компонентам, кладёт в
  `build.services`.
- `Stage::commit` — конфигурация пошла: при первом старте — после DNS и до inbound'ов; при
  reload — после того, как новые inbound'ы открылись (заменяемый сервис работает, пока не
  стартовал преемник). Если reload не удался, `Stage` просто отбрасывается.
- `Done` — `Stage` без действий.

`Build` даёт: `sections` (декодированные секции; `build.section::<T>(key)`), `plan`, `reload`
(есть ли работающая конфигурация), `checking` (сборка для `check`: юнит не открывает файлы и
сеть, например `cache` не открывает кэш-файл), `default_mark`, `dns: &Arc<DnsCell>`, `host`, `services`, и
`context()` — `Context` для сборки собственных компонентов юнита.

## Юниты модулей

| Модуль | Юнит | Публикует | Commit |
| --- | --- | --- | --- |
| `dial` | `Namespaces` | `Arc<ours_net_sys::netns::Namespaces>` (`network_namespaces`, проверяются при каждой конфигурации) | — |
| `tls` | `Store` | `ours_tls_options::Tls` — фабрика TLS над хранилищем из секции `certificate` (одно на экземпляр), с фичей `quic` — `ours_quic::tls::Factory`, TLS для QUIC над тем же хранилищем | ставит загруженные сертификаты |
| `cache` | `Cache` | `Arc<dyn ours_api::cache::Cache>`, если секция `cache` есть; переоткрывает при смене опций | делает файл текущим |
| `ntp` | `Unit` | `Arc<Ntp>` (переиспользует работающий по плану) | запуск/замена клиента |
| `router` | `DnsRules` | компилятор DNS-правил `ours_dns_types::rules::Compiler`; с `rule-set-remote` — HTTP-клиенты загрузок | — |
| `dns` | `Ranges` | `Arc<FakeRanges>` (диапазоны fake-ip из секции `dns`) | — |
| `adblock` | `Unit` | при секции `adblock`: `Arc<Shared>`, `Hook`, `Vetoes`, `Admin` (один и тот же объект через все reload'ы) | меняет фильтр на месте, запускает и останавливает загрузку списков |
| `subscriptions` | `Follow` | — (берёт `DialTable` и `Tls`) | передаёт менеджеру подписок новый список и способ загрузки |

(Точные типы — в коде модулей: `modules/system/*/src`, `modules/routing/router/src/lib.rs`,
`modules/dns/dns/src/module.rs`, `modules/config/subscriptions/src`.)

## Реестр сервисов (`Services`)

Не больше одного значения на тип (`TypeId`): `insert` заменяет, `get::<T>()` возвращает
`Option<Arc<T>>`, `require::<T>()` — ошибку «`T` is not available in this build». Модули
находят друг друга по типу, не по имени. Тип лежит в контракте или общем крейте; модуль, которому
нужен сервис другого модуля, указывает его в `requires`, чтобы сервис был опубликован раньше.

Слои сервисов одной конфигурации:

1. ядро: `Arc<DialTable>` и `Arc<Extensions>` — до юнитов;
2. юниты в порядке модулей — каждый видит опубликованное раньше (`ntp` берёт `DialTable`);
3. итоговый `Services` попадает в `Context::services` фабрик inbound/outbound/rule-set, в
   `DnsContext::services` и в `attach_services` DNS, outbound'ов и rule-set'ов (так они
   получают кеш-файл текущей конфигурации).

Отдельно — то, что опубликовала фабрика диспетчера при `Instance::new` (`Arc<Tracker>`,
`Arc<Dispatcher>`): живёт весь срок экземпляра. `Instance::service::<T>()` ищет сначала в
сервисах работающей конфигурации, затем там.

Подробнее о типе — [Сервисы](../contract/services.md).
