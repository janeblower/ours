[English](../../../architecture/config/errors.md) | Русский

# Ошибки и предупреждения

Код: `libs/yaml/src/lib.rs` (`Error`), `libs/codec/src/error.rs`, `libs/json/src/lib.rs`
(`Span::line_column`), `crates/native-config/src/entity.rs` (`located`),
`crates/config/src/lib.rs` (`error`), `crates/api/src/config.rs` (`Located`).

Загрузка останавливается на первой ошибке. Каждая ошибка указывает на место в тексте:

```
FATAL bad.yaml: 4:7: unknown field `sever`, did you mean `server`? expected one of: server, uuid, flow, …
FATAL dup.yaml: 5:3: `d` is already the name of an outbound (first at 2:3)
```

## Три формы ошибки

| Тип | Кто создаёт | Позиция |
| --- | --- | --- |
| `ours_yaml::Error { span, first, message }` (= `ours_native_config::Error`) | разбор YAML, загрузчик | спан; `first` — первое вхождение повторённого |
| `ours_codec::Error { path, offset, message }` | кодек, модули (`ours_config::error`, помощники узлов, `Scope`) | байтовое смещение |
| `ours_api::config::Located { message, span, first }` | проверки `Provide::Check` | спаны из `View::written` |

Модули работают с `ours_codec::Error`: декодер секции или блока не знает о типе ошибок
загрузчика. Загрузчик переводит её `located(error, fallback)`:

- `offset` → нулевой спан `offset..offset`; нет смещения — `fallback`, место ключа, под
  которым вызван декодер (ключ секции, блока, варианта, протокола);
- `path` кодека: при смещении отбрасывается (место дают строка и колонка); без смещения ошибка
  ставится на ключ блока, и `path` идёт префиксом сообщения — так видно, какое поле внутри
  блока неверно.

Обратный перевод — `config_error` в `rules.rs`: ошибка `Names`, вызванной модулем через
`Scope`, возвращается модулю как `ours_codec::Error`.

Ошибки сборки компонента (`Instance::check`, `Instance::new`) возникают после загрузчика, поэтому
спана у них нет.
`ours_native_config::place` находит, о чём она: ``outbound `x` ``/``inbound `x` ``/``endpoint `x` `` —
сущность по `Origin`, `parse rule[i]`/`dns rule[i]` — правило (индекс среды выполнения
выбрасывается из текста), ``names inbound `x` `` — первое `inbound: x` в файле, `log.level`/
`log.output` — поле. `check` и `run` печатают `файл: строка:колонка: сообщение`; выход из
`groups` называется группой.

`Located` от проверки становится `Error::at_span(span)` (или без позиции) с `first_at`.

## Синтаксис YAML

Парсер сообщает, где сдался (часто на следующей строке), и своими словами. `ours_yaml` пересказывает
по тому, что открыто в этом месте: незакрытая кавычка или скобка — ``unclosed quote `"` ``,
``unclosed `{`: no `}` closes it`` с позицией открывающего символа; пустой элемент потока —
`expected a value`. Пустой документ (пустой файл, только комментарий, `~`) загрузчик называет
`the configuration is empty`, а не первым недостающим полем.

## Строка и колонка

`Error::located(source)` форматирует `строка:колонка: сообщение` и ` (first at
строка:колонка)`. `Span::line_column` считает по байтам исходника, поэтому вызывающий передаёт
тот же текст, что разбирал (`read_config_at`, `reload_subscriptions`, Admin API). Позиции
спанов байтовые; парсер YAML считает символы, `ours_yaml` переводит одно в другое
([YAML](yaml-json.md)).

Спаны синтетических узлов указывают на то, из чего узел сделан: ошибка в сервере подписки
указывает на подписку (`with_span`), в правиле из `final` — на `final`, в inbound'е
`dns.listen` — на адрес.

## Тексты

Тексты по возможности говорят, как исправить:

- `` `x` is a group: use `group: x` ``, `` `listen_port` belongs in `listen: host:port` ``,
  `` `tls` belongs inside the `vless` block ``, `` `multiplex` belongs in the `mux` block ``,
  `` the kind is the key, no `type` ``;
- `finish`/`Map::finish` и кодек — `` unknown field `x`, did you mean `y`? expected one of: ... ``
  (`ours_codec::suggest`: ближайшее имя по расстоянию правки, список — до 20 имён). Ошибка
  кодека стоит на ключе. Кодек знает имена полей в форме среды выполнения, которые
  собственные блоки протокола ещё пишут как sing-box, поэтому `load_with` пересказывает его «unknown field» с именами, которые
  схема (`ours schema`) разрешает в этом месте файла; где схема места не
  описывает — без списка. Неизвестное имя выхода или группы — тоже с ближайшим (`Names`);
- не собранное в бинарник — `` ... is not built in (feature `m`) ``, неизвестное —
  `unknown ...; available: ...` ([секции](sections.md));
- кодек — `expected <тип>, found <вид>`, `<n> does not fit <тип>` (число вне диапазона типа).

Ошибки сборки (`crates/kernel/src/instance.rs`, без позиции) называют сущность по имени:
``outbound `x`: …``, ``inbound `x`: …``, ``rule-set `x`: …``, ``DNS server `x`: …``.
Ссылки, которые загрузчик не проверяет, проверяет граф ядра: имя в условии `inbound` или в
`detour` inbound'а — ``route names inbound `x`, which is not in the configuration``,
``inbound[st] names inbound `x`, …``; `detour` outbound'а — ``outbound `a` names `typo`, which is
no outbound or group`` (из YAML такую ссылку раньше отклоняет загрузчик, с позицией)
([граф](../kernel/graph.md#проверки-на-графе)).


## Предупреждения

`Scope::warn`/`Context::warn` копят строки в `Loaded::warnings`; загрузка не прерывается.
Предупреждение — когда конфигурация загрузится, но, возможно, не так, как задумано, и это
следствие изменчивости подписок:

- шаблон или имя подписки сейчас ничего не выбирает; группа пуста;
- `rank.manual.default` не участник сейчас;
- группа подписки исчезла — уходит в `final` или отказывает;
- сервер подписки не загрузился и выброшен (модуль подписок);
- то же для DNS-правила `outbound:` (`dns.rules: ...`).

Потребители: `check` печатает `WARN ...` в stderr, `run` и reload пишут в лог, к ним
добавляются предупреждения самих подписок (`runtime::warnings`).

## Ошибки сборки, а не конфигурации

Ошибки `Modules::new` (повтор ключа, точка без открывающего, цикл `requires`) — ошибки
бинарника: проверяются тестами и `const`-проверкой в `app/ours/src/modules.rs`, а не
пользователем.
