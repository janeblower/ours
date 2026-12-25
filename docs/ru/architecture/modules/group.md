[English](../../../architecture/modules/group.md) | Русский

# `group`

Группы outbound'ов: выбор человека, сохраняемый между запусками, или выбор по пробам; одного
участника или нескольких, между которыми делятся соединения.

| | |
|---|---|
| Крейт | `ours-mod-group`, `modules/routing/group` |
| Feature бинарника | `group`; `group-probe` → `ours-mod-group/probe` |
| Features крейта | `probe` (`ours-http`, `http`) |

## `requires`

- `tls` — HTTP-клиент проб берёт TLS из фабрики `ours_tls_options::Tls`
  (`Tls::of(cx.services)`).
- `cache` — выбор в группе сохраняется в файле кеша (`ours_api::cache::of`); от `ours-mod-cache`
  крейт не зависит.

## `provides`

- `Provide::Outbound { key: "group" }` — группа является outbound'ом. Пишется в секции `groups`,
  загрузчик превращает её в outbound вида `group`; `set_persistent_tag(true)` — у группы
  нативной конфигурации всегда есть имя, по нему хранится выбор.
- `Provide::Schema { name: "groups" }` — `members` называют outbound'ы или сопоставляются с ними.

Синтаксис: [`groups`](../../usage/config/groups.md).

## Зависимости

`ours-http` (пробы), `ours-tls-options`, `ours-atomic64`, `ours-bufpool`, `ours-api`,
`ours-codec`, `ours-json`, `http`.

## Устройство

- `src/options.rs` — `GroupOptions`; `Rank`: `Manual` (выбор человека), `Order` (первый
  ответивший по порядку), `Delay` (быстрейший по последней пробе), `Stable` (быстрый и ровный по
  `samples`, допуская `max_failures`); `Pick` (`Count(n)`/`All`), `Spread`, `Probe` (`url`,
  `interval`, `idle_timeout`, `tolerance`, `recovery`).
- `src/lib.rs` — `Group` (outbound): участники разрешаются через текущий `DialTable`;
  `Inner::target` выбирает участника; `Pinned` — участник, закреплённый за соединением
  независимо от последующих смен; `Unavailable` — группа без участников (подписки пусты)
  отказывает новым соединениям до reload. `inherit_selection` переносит выбор при reload;
  ушедший выбранный участник хранится в `Lost` (`gone`), пока не вернётся или не выбран другой, а в
  журнал это пишется в `start`: группу строят и для предпросмотра.
- `src/probe.rs` — `Prober`: один планировщик и I/O-рантайм на процесс; переживает reload групп,
  чтобы прогретые mux-сессии продолжали обслуживаться. Пробы ограничены семафором, таймаут 15 с;
  `probe_once` присоединяется к уже идущей проверке; у `Manual` он измеряет по URL по умолчанию и
  выбора не трогает. `pending` — участники, которых проверка ещё ждёт.
- `src/probe_disabled.rs` — сборка без `probe`: только ручные группы, без проверки.
- `src/spread.rs` — `Spreader`: `Hash` (сайт = последние две метки домена или адрес), round-robin,
  random (SplitMix64 без блокировок), `Sticky` (клиент на сайте держит участника заданное время);
  помнит до 1000 привязок.
- `src/interrupt.rs` — `Epoch`/`Signal`: прерывание существующих соединений при смене выбора
  (`interrupt_exist_connections`). Без него потоки группы прозрачны и остаются пригодными для splice.

## Особенности

Группа стартует только после commit; ручной выбор сохраняется при неудачном reload и рестарте.

## Тесты

`modules/routing/group/tests/groups.rs` (реальная пересылка, прерывание, URL-пробы, сохранённый
выбор), `tests/lifecycle.rs` (старт после commit, выбор через неудачные reload/рестарт).
