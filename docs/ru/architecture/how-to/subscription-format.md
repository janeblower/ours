[English](../../../architecture/how-to/subscription-format.md) | Русский

# Добавить формат подписки

Подписки читает модуль `subscriptions` (`modules/config/subscriptions`, крейт
`ours-mod-subscriptions`). Формат — функция-читатель; модуль пробует читателей по порядку и
переводит понятых серверов в outbounds нативной схемы, которые затем декодируют модули
протоколов при загрузке.

## Как устроено

- `parse(content, supported)` (`modules/config/subscriptions/src/lib.rs`):
  1. содержимое целиком может быть в base64 (`decode_base64`) — любой формат, не только список
     ссылок;
  2. пустое (`""`, `[]`, `{}`) — `Error::Empty`;
  3. читатели из `READERS` по порядку; первый, вернувший `Some(Collected)`, решает; если такого
     нет — `Error::Unrecognized`;
  4. `finish` отбрасывает серверы протоколов не из `PROTOCOLS` или не собранных в бинарник
     (`supported`), затем — цепочки, чьё звено выброшено (`dials through a server that could
     not be imported`); ничего не осталось — `Error::NoneImported` с первой причиной.
- `type Reader = fn(&str) -> Option<Collected>`: `None` — «не мой формат».
- `READERS` — порядок от самого строгого к самому свободному: Xray JSON (узнаётся по членам),
  Clash (по `proxies`), ссылки — последними.
- `Collector` (`src/collector.rs`) — то, через что читатель отдаёт результат:
  `add(tag, name, label, outbound)`, `claim`/`add_claimed` (тег заранее, для `detour`),
  `group(name, members, rank)`, `skip(tag, label, reason)` (с тегом — выпадают и те, кто
  дозванивается через него), `direct(tag)` (freedom/DIRECT: дозвон через него — не detour),
  `discard(tag)` (REJECT), `label(index, name)`, `finish()`.
- `json::Outbound`/`Object`/`Transport` (`src/json.rs`) — построение outbound так, как его
  пишет нативная схема. Общие разборы (uTLS, ECH, flow VLESS, порты, полосы, ранги групп) — в
  `src/common.rs`.

## Шаги

1. Файл `modules/config/subscriptions/src/<формат>.rs` с `pub fn read(content: &str) ->
   Option<Collected>`: быстро вернуть `None`, если содержимое не похоже на формат (как
   `links::read` проверяет `://`); иначе `Collector::new(FORMAT)`, по серверу — `add` или
   `skip` с причиной, `finish()`.
2. Метки (`label`) называют сервер позицией и именем, **никогда** адресом или учётными
   данными: отчёт о пропусках виден в логах и дашборде.
3. Feature в `modules/config/subscriptions/Cargo.toml`: `<формат> = [...]` (внешний парсер —
   `dep:`), добавить в `default`. В `src/lib.rs`:

   ```rust
   #[cfg(feature = "<формат>")]
   mod <формат>;
   // и в READERS — на место по строгости:
   #[cfg(feature = "<формат>")]
   <формат>::read,
   ```

   Если формат использует `common`/`xhttp`, дописать его в их `#[cfg(any(...))]`.
4. Бинарник: `sub-<формат> = ["subscriptions", "ours-mod-subscriptions/<формат>"]` в
   `app/ours/Cargo.toml` и в `default`. Строку в `LIST` добавлять не нужно: модуль один
   (`subscriptions`), формат — его feature.

## Тесты

`modules/config/subscriptions/tests/formats.rs` с фикстурами в `modules/config/subscriptions/tests/data/`: на формат —
файл-образец и `<файл>.expected.json` (результат `render`), плюс тесты пропусков и ошибок под
`#[cfg(feature = "<формат>")]`. Загрузка подписок в конфигурации (имена, фильтры, группы) —
`crates/native-config/tests/subscriptions.rs`.
