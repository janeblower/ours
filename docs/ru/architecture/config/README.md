[English](../../../architecture/config/README.md) | Русский

# Конфигурация

Как YAML-текст превращается в `ours_api::config::Config` — значение, которое получает ядро
(`ours_kernel::Instance::new`, `Instance::reload`). Синтаксис секций для пользователя описан в
[docs/usage/config](../../usage/config/README.md); здесь — механизм.

## Общая схема

```
файл .yaml ─► ours_yaml::parse ─► ours_json::Node (дерево со спанами)
                                   │
                                   ▼
          ours_native_config::load_with(text, &Decoders)      crates/native-config
            ├─ конверт: имена, defaults, final, порядок        (загрузчик)
            ├─ секция      ─► Decoders::decode_section ─► модуль (Provide::Section)
            ├─ сущность    ─► Decoders::decode_protocol ─► модуль (Provide::Inbound/Outbound)
            ├─ блок        ─► Decoders::decode / decode_side ─► модуль (Provide::Block)
            ├─ источник    ─► Decoders::expand ─► модуль (Provide::Source) ─► новые сущности
            └─ проверки    ─► Decoders::check(&dyn View) (Provide::Check)
                                   │
                                   ▼
          Loaded { config: Config, origins, warnings } ─► ядро: граф, план, сборка
```

Загрузчик не знает форматов протоколов, транспортов, правил и DNS: он разбирает конверт
документа, раздаёт узлы модулям и собирает их ответы (`Decoded`) в `Config`. `Decoders` —
таблица декодеров модулей конкретной сборки, её строит ядро (`Modules::decoders`).

## Оглавление

Путь загрузки:

- [Загрузка](loading.md) — откуда берётся текст (`-c`, `-C`, `-D`), порядок шагов `lower`,
  повторная загрузка ради подписок.
- [Конверт документа](envelope.md) — верхний уровень, что загрузчик и ядро читают сами.
- [Секции](sections.md) — `Provide::Section`, `route.<ключ>`, «не собрано».
- [Сущности](entities.md) — inbounds, outbounds, groups, rule_sets: имя, тип, блоки,
  `outbounds.defaults`.
- [Блоки и варианты](blocks.md) — `tls`, `dial`, `mux`, `transport`, `reload`; точки,
  `Provide::Block`, `Provide::Blocks`.
- [Вложенность и общие блоки](nesting.md) — правила формы: зависимое поле уровнем ниже, вид —
  ключ, общие блоки зависят от стороны, но не от протокола.

Контракт и кодек:

- [Типы `ours_api::config`](contract-types.md) — `Decoded`, `Given`, `Part`, `Blocks`,
  `Config`, `Decoders`, `Scope`, `View`, `Entity`.
- [Кодек](codec.md) — `libs/codec`, `libs/codec-derive`: `Decode`/`Encode`/`References`,
  `Cx`, `Fields`.
- [YAML и JSON](yaml-json.md) — `libs/yaml`, `libs/json`: дерево со спанами, ограничения YAML.

Связи между частями:

- [Имена и ссылки](references.md) — пространство имён, шаблоны участников групп, циклы,
  `RefKind`/`References`.
- [Правила](rules.md) — `route.rules`, `dns.rules`, `match`/`do`/`to`, точка `conditions`,
  `Written`/`flat`, rule-sets.
- [Секция `dns`](dns.md) — что DNS-модуль отдаёт другим частям: резолверы, слушатели.
- [Подписки](subscriptions.md) — `Provide::Source`, пространства имён, исчезнувшие группы.

Результат:

- [Канонический вид и reload](canonical.md) — `canonical`, `cold`, части, отпечаток,
  умолчания `ours_config::defaults`.
- [JSON Schema](schema.md) — `Provide::Schema`, `ours_config::schema`, `json_schema`, команда
  `schema`.
- [Ошибки и предупреждения](errors.md) — позиции `строка:колонка`, `located`, `first`,
  предупреждения.
- [Вид для дашборда](runtime-view.md) — `runtime`, `objects`, `Origin`, правка текста,
  `check --view`.

## Связанные разделы

- [Контракт модулей](../contract/README.md) — `Module`, `Provide`, точки и расширения целиком.
- [Ядро](../kernel/README.md) — что ядро делает с `Config`: граф, план, reload.
- [Модули](../modules/README.md) — что декодирует каждый модуль.
