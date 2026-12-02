[English](../../../architecture/kernel/README.md) | Русский

# Ядро (`ours-kernel`)

`crates/kernel` — микроядро. Оно не знает ни одного протокола, секции или условия правила: всё
это приходит от модулей через [контракт](../contract/README.md). Задачи ядра:

1. проверить список модулей бинарника и упорядочить его;
2. превратить загруженный `Config` в граф компонентов и план относительно работающей
   конфигурации;
3. построить компоненты через фабрики модулей, ничего не открывая;
4. запустить их на шардах и вести reload: что пересобрать, что оставить, как передать сокеты и
   что сделать с живыми соединениями.

```text
LIST ──► Modules::new ──► Modules ──► decoders() ──► ours-native-config ──► Config
                              │                                          │
                              └──────────────► Instance::new(config) ◄───┘
                                                  │ build(): units → outbounds → rule-sets
                                                  │          → dns → rules → inbounds → Routing
                                                  ▼
                              Runtime (шарды) ◄── Instance::start / reload / close
```

## Файлы

| Файл | Содержание | Документ |
| --- | --- | --- |
| `crates/kernel/src/modules.rs` | `Modules`: проверка и порядок списка, выдача фабрик и декодеров | [Порядок модулей](modules.md) |
| `crates/kernel/src/graph.rs` | `Graph`, `Component`: компоненты, отпечатки, зависимости | [Граф компонентов](graph.md) |
| `crates/kernel/src/plan.rs` | `PlanBetween`: план между двумя графами | [План](plan.md) |
| `crates/kernel/src/instance.rs` | `Instance`: сборка, старт, reload, закрытие | [Экземпляр](instance.md), [Reload](reload.md) |
| `crates/kernel/src/runtime.rs` | `Runtime`, `Shard`: поток на CPU | [Runtime и шарды](runtime.md) |
| `crates/kernel/src/adapter.rs` | `no_rule_sets`, `no_rules`: заглушки для сборок без router; `no_dns` лежит в `crates/api/src/dns.rs` и реэкспортируется | [Экземпляр](instance.md) |

Юниты и реестр сервисов, через которые модули с состоянием живут между конфигурациями, —
[Юниты и сервисы](units.md).

Сами типы `ComponentId`, `Plan`, `Change`, `ShardInfo`, `Handover` объявлены в `ours-api`
(`crates/api/src/component.rs`, `plan.rs`, `shard.rs`): модули тоже их видят (DNS-модуль и
юниты читают план).

## Зависимости ядра

`ours-api`, `ours-config`, `ours-runtime` и библиотеки (`ours-bufpool`, `ours-codec`, `ours-json`,
`ours-net-sys`, `ours-clock`), а также `tokio` и `tracing`. Модули от ядра не зависят; ядро
вызывается только из `app/` (см. [Слои](../layers.md)).
