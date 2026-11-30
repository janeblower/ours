[English](../../../architecture/config/yaml-json.md) | Русский

# YAML и JSON

Код: `libs/yaml` (`ours-yaml`), `libs/json` (`ours-json`).

## Дерево

Общий формат для всех частей конфигурации — дерево `ours_json`:

```rust
pub struct Node   { pub value: Value, pub span: Span }
pub enum   Value  { Null, Bool(bool), Number(Number), String(String), Array(Vec<Node>), Object(Vec<Member>) }
pub struct Member { pub key: String, pub key_span: Span, pub value: Node }
pub struct Span   { pub start: usize, pub end: usize }   // байты исходного текста
```

- Карта — `Vec<Member>`, порядок ключей сохраняется: от него зависят порядок сущностей и
  правил.
- `Number` хранит литерал (`from_literal`, `as_str`): ни точность, ни запись не теряются до
  декодирования в конкретный тип.
- Спан есть у каждого значения и у каждого ключа; `Span::line_column(source)` переводит его в
  строку и колонку. `Node::new(value)` даёт нулевой спан — для значений, которых нет в тексте
  (канонический вид, синтетические узлы).

Это же дерево — канонический вид `Decoded::canonical` (только `Value`, без спанов) и вход
кодека. Отдельного типа «нативная конфигурация» нет.

## YAML: `ours_yaml::parse`

Разбор на `saphyr-parser` (YAML 1.2, события) с превращением в `Node`. Ограничения — отказ с
позицией:

| Что | Сообщение |
| --- | --- |
| якорь `&a`, алиас `*a` | `` anchors/aliases are not allowed: use `defaults` for repeated values `` |
| merge key `<<` | `` merge keys are not allowed: use `defaults` ... `` |
| тег `!!str`, `!x` | `tags are not allowed` |
| нестроковый ключ | `a key must be a string` |
| повтор ключа | `` repeated key `x` `` + `(first at строка:колонка)` |
| несколько документов | `a configuration is one YAML document` |
| `.inf`, `.nan` | `infinity and NaN are not valid values` |

Почему так: дашборд и `check --view` показывают объекты конфигурации, а якоря и слияния
исчезают при разборе; повторы решаются `outbounds.defaults`, который виден как объект.
Повтор ключа в Go-совместимом кодеке слился бы молча — здесь он запрещён на уровне разбора.

Скаляры — по core schema YAML 1.2, и типизируются **только простые** (plain): `null`/`~`/пусто
— `Null`, `true`/`false` (три регистра) — `Bool`, десятичные, `0x`, `0o`, экспонента —
`Number`; всё остальное и любой скаляр в кавычках или блочный — `String`. Пустой документ —
`Null` (пустая конфигурация).

Спаны: парсер считает символы, `CharOffsets` переводит их в байтовые смещения.

`ours_yaml::Error { span, first, message }` — общий тип ошибки загрузчика, не только разбора
(`ours_native_config::Error` — его реэкспорт); см. [ошибки](errors.md).

## JSON: `ours_json`

`libs/json` — JSON так, как его читает и пишет sing-box:

- `parse`/`parse_with_comments` — комментарии `//`, `#`, `/* */` и висячие запятые;
  каждое значение со спаном. Конфигурацию в JSON продукт не читает; JSON — это файлы
  rule-set'ов в исходном формате sing-box, ответы подписок (Xray JSON) и тесты совместимости.
- `to_string_pretty` — тот же текст, что даёт Go `encoding/json` с отступом в два пробела.
  Им сериализуется канонический вид для отпечатка reload, `check --view`, Admin API.
- `comment` — комментарии, привязанные к путям, и их запись обратно (как в JSON-форке sing).

## Правка текста

YAML-текст не перегенерируется из дерева: дашборд правит исходник по месту
(`ours_native_config::edit`), сохраняя комментарии и форматирование остального документа —
см. [вид для дашборда](runtime-view.md).
