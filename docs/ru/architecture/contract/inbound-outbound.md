[English](../../../architecture/contract/inbound-outbound.md) | Русский

# Inbound и outbound

`Provide::Inbound`, `Provide::Outbound`, `Provide::Blocks` — `crates/api/src/module.rs`;
трейты — `crates/api/src/adapter.rs`.

## Тип сущности

```rust
Provide::Inbound  { key: &'static str, decode: BlockDecoder, build: InboundFactory }
Provide::Outbound { key: &'static str, decode: BlockDecoder, build: OutboundFactory }
```

`key` — тип сущности и ключ её протокольного блока в YAML (`vless:` внутри inbound). Загрузчик
декодирует протокольный блок через `decode` (`fn(&Node) -> Result<Decoded>`); остальные блоки
сущности (`tls`, `transport`, `mux`, `dial`) — декодеры их модулей
([Точки и расширения](points.md)). Всё вместе — `Blocks` сущности; `Blocks::kind()` — ключ
протокольного блока.

Типовые декодеры в `ours_api::config`: `listener::<T>` (протокольный блок inbound:
`listen: host:port` разбирается на `listen`/`listen_port`, родные имена слушателя, поля sing-box,
заменённые действиями правил, — ошибка), `listener_with_users::<T>` (то же; `users` вне холодной
формы — их смена идёт через `hot_changed` без пересборки),
`dialer::<T>` (outbound: `server: host:port`, `udp_over_tcp` по присутствию, без членов блока
`dial`).

Фабрики:

```rust
type InboundFactory  = fn(tag: &str, blocks: &Blocks, cx: &Context<'_>) -> Result<Arc<dyn Inbound>, String>;
type OutboundFactory = fn(tag: &str, blocks: &Blocks, cx: &Context<'_>) -> Result<Arc<dyn Outbound>, String>;
```

Фабрика достаёт своё через `blocks.protocol::<T>()` и `blocks.get::<T>("tls")`, сервисы — через
`cx.services` ([Типы времени выполнения](runtime-types.md)). Ничего не открывает: сокеты
открываются в `Inbound::start`.

## Какие блоки берёт тип

```rust
Provide::Blocks { section: "inbounds" | "outbounds", key, blocks: &["tls", "transport", "dial", ...] }
```

Список блоков, которые принимает тип помимо протокольного. Тип, который ничего не объявил, не
берёт ни одного блока модулей: загрузчик ответит «`kind` takes no `tls` block». Блок `reload`
принадлежит ядру и разрешён всем. Список может зависеть от features (`vless` берёт `mux` только с
feature `mux`).

## Трейт `Inbound`

| Метод | Когда | Что |
| --- | --- | --- |
| `start(dispatcher, shard, sockets)` | на каждом шарде, внутри его рантайма | открыть слушатели (или взять переданные, если `!shard.owned`), положить копии в `Handover`, принимать и отдавать диспетчеру; ошибка не оставляет на шарде ничего открытого |
| `socket_identity()` | reload | с чем привязаны слушающие сокеты (`SocketIdentity`); ядро передаёт сокеты преемнику, который сообщает то же; по умолчанию `None` |
| `close()` | закрытие/замена | перестать принимать на всех шардах; future завершается, когда сокеты закрыты; принятые соединения продолжают жить |
| `attach(cx, dial_table)` | сразу после сборки | для inbound'ов, которые сами дозваниваются |
| `validate_hot(blocks)` / `hot_changed(blocks)` | reload без пересборки | проверить и применить «горячие» изменения (пользователи и т. п.) — только для новых соединений |
| `inject(dispatcher, stream, source)` | другой inbound назвал этот своим `detour` | принять поток, как от клиента `source`; по умолчанию `Unsupported` |
| `inject_packet(dispatcher, conn, source)` | то же для потока датаграмм | принять датаграммы `conn`, как будто клиент `source` слал их на адрес, который несёт каждая, и отвечать через `conn`; по умолчанию `Unsupported` |

Передача сокетов — [Runtime и шарды](../kernel/runtime.md); горячие изменения —
[Reload](../kernel/reload.md).

## Трейт `Outbound`

Обязательные: `kind()`, `tag()`, `connect_stream(&Metadata)`, `connect_packet(&Metadata)`.
Остальное — с реализацией по умолчанию:

- `supports(network)`, `transparent()` (direct без своих настроек), `multiplex()`;
- `as_group()` даёт доступ к `Group` для выбора участника, проб, замораживания маршрута
  конкретного соединения и переноса ручного выбора при reload;
- `connection_member()` показывает участника уже выбранного маршрута для учёта соединения;
- `attach_services(&Services)`, `start()` и `close()` управляют жизненным циклом. Сохранённый
  при reload outbound продолжает работать;
- `host_cell()` открывает ядру доступ к ячейке настроек хоста, которую читает dialer.

При сборке dialer берёт `DialTable` из сервисов. Успешный reload публикует таблицу и обновляет
`HostCell` сохранённых outbound'ов. Предпросмотр и неудачный reload оставляют прежние значения.
См. [Экземпляр](../kernel/instance.md).

## Endpoint

```rust
Provide::Endpoint { key: &'static str, decode: BlockDecoder, build: EndpointFactory }
type EndpointFactory = fn(tag: &str, blocks: &Blocks, cx: &Context<'_>) -> Result<Endpoint, String>;
pub struct Endpoint { pub inbound: Arc<dyn Inbound>, pub outbound: Arc<dyn Outbound> }
```

Секция `endpoints` sing-box: одна сущность — и outbound, и inbound. Загрузчик кладёт её в
`Config::endpoints`; имя попадает в пространство имён outbound'ов (`to: {outbound: wg}`,
`detour`) и в имена inbound'ов (условие `inbound`). Блоки сущности — как у outbound'а: `dial`,
если тип его объявил (`Provide::Blocks { section: "endpoints", ... }`), и `reload`.

Ядро строит endpoint один раз и ставит обе стороны: outbound — в таблицу outbound'ов под именем
endpoint'а (имя, совпавшее с outbound'ом, — ошибка), inbound — в список inbound'ов
(`Inbound::start` на каждом шарде). В графе компонентов endpoint — два компонента,
`outbound[тег]` и `inbound[тег]`, с одними блоками: reload сохраняет или пересобирает обе стороны
вместе. Единственная реализация — [`wireguard`](../modules/wireguard.md).

## Ошибка «не собрано»

`unavailable(kind, type_name, implemented)` формирует «`kind` type `x` is not built in
(feature `x`)» или «is not implemented yet»; `Modules::inbound/outbound` добавляет
«available: ...».
