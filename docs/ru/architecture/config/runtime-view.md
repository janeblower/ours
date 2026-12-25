[English](../../../architecture/config/runtime-view.md) | Русский

# Вид для дашборда

Код: `crates/native-config/src/view.rs` (`runtime`), `crates/native-config/src/edit.rs`,
`crates/native-config/src/tree.rs` (`Origin`, `Segment`), `app/ui/src/api.rs`,
`app/ours/src/main.rs` (`check --view`).

Дашборд показывает конфигурацию двумя способами: **как её поняли модули** (runtime-вид) и
**как она написана** (объекты текста). Связывает их `Origin`.

## Runtime-вид

`ours_native_config::runtime(&Config) -> Value`:

```json
{
  "sections":  { "<ключ>": <canonical>, ... },
  "inbounds":  { "<имя>": { "type": "<тип>", "<блок>": <canonical>, ... } },
  "outbounds": { ... },
  "endpoints": { ... },
  "rule_sets": { ... }
}
```

- Источник — только `Config`: секции с непустым `canonical`, сущности как `type` + блоки.
  Это вид после всех превращений: группы с разрешёнными участниками, серверы подписок,
  синтетический `block`, слушатели `dns.listen`, блоки `domain_resolver`, правило
  `hijack-dns` первым в `route.rules`.
- Имена полей — те, что у типов опций (`fwmark: "0x1"`, `outbound`, `listen_port`): это вид
  декодированного значения. Общие блоки (`tls`, `dial`, `listener` входа, `route.dial`) — как
  написаны; собственные блоки протокола ещё могут быть плоскими именами sing-box.
- Правила — те, что обходит маршрутизатор; их индексы совпадают с индексами в трассировке и
  графе компонентов. Условия модулей подняты к прочим (`flat`).

## Объекты текста

Загрузчик по ходу записывает `Origin { id, path, count }` для каждого объекта:

| `id` | `path` |
| --- | --- |
| `inbound[x]` | `inbounds.x`; слушатель DNS — `dns.listen` |
| `outbound[x]` | `outbounds.x`, `groups.x`; сервер/группа подписки — `subscriptions.<подписка>`; синтетический `block` — `route.final` |
| `endpoint[x]` | `endpoints.x` |
| `rule-set[x]` | `rule_sets.x` |
| `route`, `dns`, `route.final`, `dns.final` | ключ |
| `route.rules[i]` | `route.rules[j]` с `count` (2 для `do: options` + `to`); правило загрузчика — `dns.listen` или `route.final` |
| `dns-server[x]` | `dns.upstreams.x` или `dns.fakeip` |
| `dns.rules[i]` | `dns.rules[j]` с `count` |

`i` — индекс в runtime-виде, `j` — индекс элемента в тексте; они расходятся, когда правило
занимает два элемента или загрузчик добавил свои. `load_located` возвращает `origins`,
`objects(source, decoders)` — карту `id → {path, text}`, где `text` — фрагмент исходника
(`object_fragment`).

## Правка по месту

Дашборд меняет текст, а не дерево: YAML не перегенерируется, комментарии и форматирование
остального документа сохраняются.

- `replace_object(source, &origin, text)` — заменить объект (для объекта из нескольких
  элементов списка — эти элементы);
- `move_object(source, &origin, before)` — переставить элемент списка перед другим того же
  списка или в конец (порядок правил);
- `set`, `insert`, `remove` — записать значение, добавить элемент списка, убрать ключ или элемент по
  пути (ключи и номера элементов), какому бы объекту он ни принадлежал; `expand` сначала превращает
  короткую запись в словарь. Коллекция в скобках на этом пути переписывается блоком;
- `block(&value)` — значение текстом YAML; `position(source, &path)` — строка и колонка пути;
- `object_fragment`, `path_text` — прочитать фрагмент, путь текстом.

После правки текст загружается заново тем же загрузчиком; ошибка возвращается с
`строка:колонка` в новом тексте. Сохранение в файл — только при единственном `-c`.

## `check --view`

```
ours check -c config.yaml --view
```

печатает `{"config": runtime(&config), "objects": objects(source)}` — то же, что получает
дашборд, без запуска экземпляра. Удобно, чтобы увидеть, во что превратились `defaults`,
шаблоны групп, подписки и `final`. Секреты скрыты, если не указан
`--secrets`.

Пример: группа `members: [direct-out, {match: "direct-*"}]` даёт в runtime-виде
`"group": {"members": ["direct-out"]}` — дубликат выброшен, шаблон разрешён; `dial: {fwmark: 1}`
из `defaults` — `"dial": {"fwmark": "0x1"}` у каждого outbound'а.

## Прочие команды

- `check` без флагов — загрузка, предупреждения, `Instance::check` (сборка без запуска и без открытия кэш-файла).
- `check --diff other.yaml` — план reload между `-c` и `other.yaml` (`app/ours/src/diff.rs`).
- `check --fetch` — содержимое подписок ([подписки](subscriptions.md)).
