[English](../../../architecture/how-to/section.md) | Русский

# Добавить секцию верхнего уровня

Секция — ключ верхнего уровня YAML (`ntp`, `log`, `http_clients`, `subscriptions`…), которую
декодирует модуль. Образец — `modules/system/ntp`: секция `ntp`, её схема и юнит, который
строит, запускает и при reload сохраняет или заменяет компонент.

## 1. Декодер секции

`Provide::Section { key, kind, decode }`, где `decode: fn(&Node, &dyn Scope) ->
ours_codec::Result<Decoded>` (`ours_api::config::SectionDecoder`). Нативная запись может
отличаться от sing-box — декодер переводит её в опции sing-box и декодирует их
(`modules/system/ntp/src/lib.rs`, `fn section`):

- `config::members(node, "ntp")` — члены объекта;
- `config::split_address(&mut fields, "server", "server_port", true)` — `host:port`;
- `config::take`, `config::rename` — блок `dial` и переименования (`interface` →
  `bind_interface`);
- `scope.any(&value, "detour")` — проверить ссылку на исходящий;
- `config::Decoded::of::<NTPOptions>(&node)` — декодировать с точными именами членов.

`kind: Some(ComponentKind::Ntp)` — вся секция — один компонент этого вида для плана reload:
`Decoders::decode_section` вызывает `.whole(kind)` на том, что вернул декодер. Секция из
нескольких компонентов даёт `None` и называет их сама (`.each(kind, name)` — каждый элемент
списка — компонент, как `http_clients`). Вид без собственного варианта —
`ComponentKind::Other(name)`; секция, изменяемая на месте, тоже может быть компонентом, как
`adblock`, а способ применения выбирает её юнит.

Ключ может быть составным: `ours-mod-router` декодирует `route.rules` и
`route.default_http_client` отдельно от остальной `route`.

## 2. Схема

`Provide::Schema { name: "<key>", schema }` — часть JSON Schema для этой секции
(`modules/system/ntp/src/options.rs`, `fn schema`: поля из таблицы `#[derive(Options)]`
без `enabled`, `server_port` и членов диалера, плюс ссылка на `dial`).

## 3. Юнит

Секция ничего не делает сама: её берёт юнит модуля — `Provide::Unit(|| Box::new(Unit))`,
`impl ours_api::Unit` (см. [Ядро](../kernel/README.md)):

- `build(&mut Build)` — до сборки компонентов, ничего не открывая (неудачный reload нечего
  откатывать): `build.section::<NTPOptions>("ntp")`, контекст `build.context()`; опубликовать
  то, что нужно компонентам, в `build.services.insert(...)`; взять чужое —
  `build.services.require::<T>()?`. Вернуть `Stage`.
- `Stage::commit` — конфигурация пошла в работу: запуск нового, остановка заменённого.
- `close` — экземпляр останавливается.
- Переиспользование при reload: `build.plan.change(&ComponentId::singleton(ComponentKind::Ntp))`
  — `None`, если план секцию не изменил (`Ntp::reusable`).

## 4. Вне модуля

1. **Загрузчик.** Список секций верхнего уровня не выводится из модулей:
   - `TOP_LEVEL` в `crates/native-config/src/entity.rs` задаёт допустимые ключи и их порядок в схеме.
   - Загрузчик декодирует секции в несколько этапов. Ключ добавляют в этап, входы которого
     читает декодер:
     - до сущностей: список ключей в `crates/native-config/src/entity.rs`, который начинается с
       `log` (`log`, `certificate`, `ntp`, `network_namespaces`, `http_clients`, `adblock`);
     - после сущностей и их проверок: список с `cache`, `reload`, `runtime`, `admin` в том же
       файле;
     - `route` и `route.rules` декодируются в `rules.rs`, `dns` — в `dns.rs`.
2. **Бинарник.** Feature и `LIST` — [module.md](module.md). Если секция задана, а модуль не
   собран, загрузчик ответит `` `<key>` is not built in (feature `<module>`) `` — имя берётся
   из таблицы `build.rs`.

## 5. Тесты

`modules/system/ntp/tests/instance.rs` — секция в живом экземпляре: компонент строится и
стартует с экземпляром, останавливается с ним; reload без изменений сохраняет тот же `Arc`,
изменение `interval` — заменяет (`reloaded.plan.changes` содержит `ComponentKind::Ntp`).
Плюс тест загрузчика на ошибки записи (`crates/native-config/tests/load.rs`, `schema.rs`).
