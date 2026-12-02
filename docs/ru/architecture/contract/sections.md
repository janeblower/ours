[English](../../../architecture/contract/sections.md) | Русский

# Секции, источники, проверки

`Provide::Section`, `Provide::Source`, `Provide::Check`, `Provide::RuleSet` —
`crates/api/src/module.rs`; типы функций — `crates/api/src/config.rs`. Как загрузчик их
применяет — [Секции](../config/sections.md), [Сущности](../config/entities.md),
[Подписки](../config/subscriptions.md); здесь — что модуль обязуется дать.

## `Section` — своя секция верхнего уровня

```rust
Provide::Section { key: &'static str, kind: Option<ComponentKind>, decode: SectionDecoder }
type SectionDecoder = fn(node: &Node, scope: &dyn Scope) -> Result<Decoded>;
```

Модуль сам декодирует секцию в свой тип; результат лежит в `Config::sections` под тем же
ключом, и юнит или фабрика модуля берёт его обратно (`Build::section::<T>(key)`,
`Blocks::get::<T>(key)`). `kind` — компонент, которым секция является целиком, если является:
`Decoders::decode_section` добавляет его к декодированному значению как `whole(kind)`. Секция
из нескольких компонентов (`http_clients`, `dns`) даёт `None` и называет их в своих частях.

`Scope` даёт декодеру знание об остальной конфигурации: виды и имена
сущностей, ссылки, выбор по шаблону, rule-set'ы, расширения точек, предупреждения.

Ключ может быть «путём» внутри секции ядра: `router` владеет `route.rules` и
`route.default_http_client`, а остальной `route` декодирует ядро.

`Decoded` секции кроме значения несёт: `parts` — компоненты для графа reload
([Граф](../kernel/graph.md)); `defaults` — какие компоненты становятся «по умолчанию»;
`gives` — блоки, которые секция отдаёт сущностям; `written` — где записан каждый элемент
списка; `cold` — часть, меняющая отпечаток.

| Ключ | Модуль |
| --- | --- |
| `log`, `reload`, `runtime`, `route` | ядро (`own()` в `crates/kernel/src/modules.rs`) |
| `admin` | Admin API (`ui::MODULE` в `app/ui/src/lib.rs`) |
| `certificate` | `tls` |
| `cache` | `cache` |
| `network_namespaces` | `dial` |
| `ntp` | `ntp` |
| `http_clients`, `route.rules`, `route.default_http_client` | `router` |
| `dns` | `dns` |
| `adblock` | `adblock` |
| `subscriptions` | `subscriptions` |

Секция, которую в сборке никто не читает, — ошибка «`key` is not built in (feature `m`)» или
«unknown `key`» (`Decoders::decode_section`).

## `Source` — сущности, которых нет в тексте

```rust
Provide::Source { section: &'static str, expand: Expand }
type Expand = fn(node: &Node, scope: &dyn Scope, held: Option<&(dyn Any + Send + Sync)>) -> Result<Expanded>;
```

Секция «стоит за» inbound'ами, outbound'ами или ведущими правилами маршрута, которые модуль
добавляет рядом с написанными (`Entity { section, name, node, namespace }`). Сущность дана в
форме родного YAML и читается так же, как написанная. Сейчас:

- `dns` — inbound'ы для `dns.listen`;
- `subscriptions` — outbound'ы серверов подписок, в своём пространстве имён (`namespace`):
  такие имена приходят и уходят, и ссылаться на них могут только группы.

`held` — откуда читать вместо внутреннего состояния модуля (черновик дашборда, тест):
`Decoders::with_held(section, value)`. `Scope::accepts(entity)` позволяет источнику отбросить
то, что не загрузится.

## `Check` — требования к остальной конфигурации

```rust
Provide::Check(fn(view: &dyn View) -> Result<(), Located>)
```

Выполняется после декодирования всего. `View` показывает inbound'ы и outbound'ы других модулей
только через их декодированные `Blocks` (`Seen`) и места в тексте (`written`). `Located` —
сообщение и спаны (`first` — более раннее из двух несовместимых мест). Первая находка
останавливает проверку. Сейчас их две: `tproxy` (`auto_nft` только у одного inbound'а, DNS
слушает там, куда ведёт перенаправление, ни один outbound не метит сокеты битами `auto_nft`) и
`tun` (`auto_redirect` только у одного inbound'а, не вместе с `auto_nft`, ни один outbound не метит
свои сокеты).

## `RuleSet` — источник rule-set'а

```rust
Provide::RuleSet { key: "remote" | "file" | "inline", decode: SectionDecoder }
```

Декодирует определение rule-set'а с данным источником; строит rule-set фабрика `RuleSets`
того же модуля ([Правила и rule-set'ы](routing.md)). Все три предоставляет `router`;
отсутствующий источник — «rule-set source `x` is not built in» или «unknown rule-set source».
