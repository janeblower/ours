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
| Выбор отдельно для TCP и UDP | **есть**: как у эталона (`selectedOutboundTCP/UDP`): пробы по TCP, UDP-выбор пропускает участников без UDP | `modules/routing/group/src/probe.rs` | — |
| Проба | **иначе**: HTTP(S) `HEAD` по URL с таймаутом 15 с, не больше 10 одновременных на группу; `unified delay` Clash нет | `modules/routing/group/src/probe.rs` | низкий приоритет |
| Xray `fallbackTag` балансировщика | **нет** | `modules/config/subscriptions/src/xray.rs` (`balancer_rank`) | сделать: аналог — группа `order` поверх |
| Clash `exclude-filter`, `filter`, `use` (providers) у групп | **нет** при импорте | `modules/config/subscriptions/src/clash.rs` | низкий приоритет: у нас фильтры на уровне подписки |
| Сохранение выбора | **иначе**: выбор `manual` хранится в `cache_file` по имени группы; `store_selected` Clash API включён всегда, если включён кэш | `modules/routing/group/src/lib.rs` (`attach_services`) | — |
| Пустая группа | **иначе**: разрешена только для групп из подписок (`allow_empty` ставит загрузчик) | `crates/native-config/src/entity.rs` (`group`) | — (дизайн) |

## Сверх эталона

`pick` больше 1 и `spread` (`hash`, `sticky`, `round-robin`, `random`), `stable` с
`max_failures`, `recovery`, шаблоны в `members`, группы как участники групп с проверкой циклов,
наследование ручного выбора через перезагрузку (`inherit_selection`).

Импорт балансировщиков Xray и групп Clash — в [подписках](subscriptions.md). Ошибки сборки
группы — в [формате конфигурации](config-format.md).
