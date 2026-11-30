[English](../../../architecture/modules/rule-process.md) | Русский

# `rule-process`

Условия правил по процессу за соединением, как в sing-box 1.14.4: `process_name`,
`process_path`, `process_path_regex`, `user`, `user_id`. Андроидные `package_name` и
`package_name_regex` объявлены, чтобы отклонять их с ошибкой «only supported on Android».

| | |
|---|---|
| Крейт | `ours-mod-rule-process`, `modules/routing/rule-process` |
| Feature бинарника | `rule-process` (входит в `rule-conditions`) |
| Features крейта | нет |

## `requires`

`router` — модуль расширяет его точку `conditions`; без `router` условий негде применить. Крейт
от `ours-mod-router` не зависит (только dev-зависимость): связь — по имени точки.

## `provides`

Семь `Provide::Condition(Entry { .. })` — варианты точки `conditions`. Каждый: ключ в `match`,
`Group::Each` (условие — своя группа), `applies: EVERYWHERE` (`Place::Route` и `Place::Dns`:
правила маршрута, DNS и rule-set'ы), декодер и схема значения.

Синтаксис: [`route`](../../usage/config/route/README.md).

## Зависимости

`ours-net-info` (`proc::executable_name` и поиск процесса), `ours-api`, `ours-codec`, `ours-json`, `regex`.

## Устройство

`src/lib.rs`: `Item` реализует `ours_api::rules::Condition` и сопоставляет найденный процесс
(`paths`, `user`, `uid`) с одним из видов (`Name`, `Path`, `PathRegex`, `User`, `UserId`).

Сам поиск процесса делает диспетчер, и только когда правило его требует (`RuleNeeds` в
`router`), и только для соединений с адресов самого хоста — как sing-box.

## Тесты

`modules/routing/rule-process/tests/rules.rs` — условия в правилах маршрута, DNS и rule-set'ах
через `router`.
