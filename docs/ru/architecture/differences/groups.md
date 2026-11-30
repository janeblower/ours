[English](../../../architecture/differences/groups.md) | Русский

# Группы

У нас: модуль `modules/routing/group` (`options.rs`, `lib.rs`, `probe.rs`, `spread.rs`,
`interrupt.rs`), разбор `members` — `crates/native-config/src/entity.rs` (`group_members`,
`group`). Эталон: `protocol/group/selector.go`, `urltest.go` sing-box v1.14.4; балансировщики
и `observatory` Xray.

## Соответствие

| Эталон | У нас |
|---|---|
| `selector` (`outbounds`, `default`, `interrupt_exist_connections`) | `rank: manual` (`default`), `interrupt_exist_connections` |
| `urltest` (`url`, `interval`, `tolerance`, `idle_timeout`) | `rank: delay` с `probe` |
| Clash `fallback` | `rank: order` (+ `recovery`) |
| Clash `load-balance`, Xray `random`/`roundRobin` | `order` + `pick: all` + `spread` |
| Xray `leastPing` | `delay` |
| Xray `leastLoad` (`expected`, `baselines`, `costs`, `tolerance`) | `stable` (`pick`, `samples`, `max_failures`) — **частично** |

## Расхождения

| Что | Статус | Где | Оценка |
|---|---|---|---|
| Ручной выбор в группе с пробами (Clash `url-test` с фиксацией) | **нет**: ``the group chooses by … itself`` | `modules/routing/group/src/lib.rs` (`select`) | низкий приоритет |
| Выбор отдельно для TCP и UDP | как эталон (`selectedOutboundTCP/UDP`): пробы по TCP, UDP-выбор пропускает участников без UDP | `modules/routing/group/src/probe.rs` (`choose`) | — |
| Проба | HTTP(S) `HEAD` по URL с таймаутом 15 с, не больше 10 одновременных на группу; `unified delay` Clash нет | `modules/routing/group/src/probe.rs` | низкий приоритет |
| Xray `leastLoad`: `baselines`, `costs`, `maxRTT`, `tolerance` | **нет**: при импорте берутся только `expected` и `sampling` | `modules/config/subscriptions/src/xray.rs` (`balancer_rank`) | сделать при спросе |
| Xray `fallbackTag` балансировщика | **нет** | там же | сделать: аналог — группа `order` поверх |
| Clash `relay` | **нет** (цепочка, не выбор) | `modules/config/subscriptions/src/clash.rs` (`read_group`) | сделать через `dial.detour`-цепочку |
| Clash `exclude-filter`, `filter`, `use` (providers) у групп | **нет** при импорте | `modules/config/subscriptions/src/clash.rs` | низкий приоритет: у нас фильтры на уровне подписки |
| Сохранение выбора | выбор `manual` в `cache_file` по имени группы; `store_selected` Clash API — **иначе** (всегда, если кэш включён) | `modules/routing/group/src/lib.rs` (`attach_services`) | — |
| Ошибки сборки | `no members`, ``default `y` is not a member`` — при сборке, без позиции | `modules/routing/group/src/lib.rs` | сделать: проверка в загрузчике |
| Пустая группа | разрешена только для групп из подписок (`allow_empty` ставит загрузчик) | `crates/native-config/src/entity.rs` (`group`) | — (дизайн) |

## Сверх эталона

`pick` больше 1 и `spread` (`hash`, `sticky`, `round-robin`, `random`), `stable` с
`max_failures`, `recovery`, шаблоны в `members`, группы как участники групп с проверкой циклов,
наследование ручного выбора через перезагрузку (`inherit_selection`).
