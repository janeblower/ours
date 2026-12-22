[English](../../../architecture/contract/runtime-types.md) | Русский

# Типы времени выполнения

Общие типы контракта, через которые компоненты работают с соединениями и друг с другом.

## Соединение

- `Metadata` (`crates/api/src/session.rs`) — что известно о соединении: `id`, `inbound` (тег),
  `inbound_type`, `network` (`Tcp`/`Udp`), `source`, `destination` (`Destination::Socket` или
  `Domain(name, port)`), override адреса/порта от правил, флаги UDP. Узнанное по ходу —
  `Learned` (лениво, `metadata.learn()`): исходное назначение, сниффанный протокол и домен,
  клиент, резолвленные адреса, fake-адрес, пользователь, процесс (`Process`), MAC и hostname
  источника, тип интерфейса. `restore_destination()` возвращает назначение, которое видел
  inbound (для повторного обхода правил).
- `Stream` (`crates/api/src/stream.rs`) — поток байтов:
  `Tcp`, `Spliced(Box<dyn Splice>)` — протокол над сокетом, каждое направление
  которого может отдать сокет в `splice`, когда протоколу там больше нечего делать, и `Boxed`.
  TLS использует `Spliced` для kTLS, работы с TLS-записями и возврата байтов от сниффера.
- `PacketConn` — пакетный поток: `poll_recv` → `(Buf, Destination)`, `poll_send_ready`, `send`,
  `poll_flush`, `enable_batching`. Обёртки: `Prefixed` (данные, прочитанные сниффером, впереди
  потока), `Queued` (пакеты, взятые сниффером). `Framed` — пакеты поверх байтового потока в
  раскладке `PacketCodec` (sing-mux, Trojan, UoT), с одной очередью и её пределами; `poll_drain`
  — запись того, что накопил писатель.
- `ours_net_sys::batch` — батчинг UDP-сокетов (`Receiver`, `Sender`), общий для direct, прозрачного
  NAT и кадрированных UDP-транспортов.
- `Destination` в раскладках адреса `ours-wire`: `read`, `write`, `written_len` (и `*_optional`
  для «без адреса» раскладки) в `Variant` протокола; `read_from` и `read_optional_from` снимают
  адрес с потока; `from_host` читает хост, записанный текстом.

## Контекст сборки

`Context<'a>` (`crates/api/src/adapter.rs`) — то, что фабрика компонента видит помимо своих
блоков:

| Поле | Что |
| --- | --- |
| `default_mark` | `route.default_mark` для outbound'а без своей метки |
| `dns: &Arc<DnsCell>` | DNS работающей конфигурации |
| `host: Option<&Arc<dyn Host>>` | интерфейсы хоста и поиск процессов/соседей |
| `services: &Services` | сервисы конфигурации ([Сервисы](services.md)) |

`Outbounds { tagged, default }` — outbound'ы конфигурации для компонентов, которые сами
открывают соединения (rule-set'ы, DNS).

## Ячейки, переживающие reload

Компоненты, переиспользованные reload'ом, должны видеть то, что работает сейчас, а не то, с
чем их построили. Поэтому они держат ячейки, а ядро меняет их содержимое:

- `DnsCell` (`crates/api/src/dns.rs`) — текущий `Dns` и `route.default_domain_resolver`;
  `lookup` подставляет резолвер по умолчанию, если у outbound'а нет своего. DNS-транспорты
  держат её слабо (`DnsContext::dns: Weak`), потому что DNS владеет транспортами.
- `DialTable` (`crates/api/src/dial_table.rs`) — outbound'ы по тегу для `detour`
  (`ArcSwap`-снимок). Dialer держит её через `Weak`: таблица владеет outbound'ами, outbound —
  dialer'ом, сильная ссылка назад держала бы конфигурацию вечно. Переключается вместе с
  маршрутизацией ([Reload](../kernel/reload.md)).

## Хост и сеть

- Трейт `Host` реализует `ours_runtime::host::SystemHost`. Для каждой конфигурации он
  создаётся из `route` (`ours_config::options::host_options`) и предоставляет интерфейсы и интерфейс маршрута по умолчанию, поиск процесса по
  сокету, соседи (MAC, hostname из DHCP-лизов). `probe(needs)` отвергает конфигурацию, чьим
  условиям нужен недоступный механизм. Ставится dialer'ам (через `HostCell`) и
  передаётся правилам.
- `NetworkOptions`, `Selection` (`crates/api/src/network.rs`) — сетевая стратегия: типы
  интерфейсов, fallback, задержка; `Selection::Default` или `Interfaces { primary, fallback }`.
  Сам выбор (`ours_runtime::host::select`) и перевод типов `ours-net-info` в типы контракта
  (`InterfaceType`, `session::Process`, `host::Neighbour`) — в `ours-runtime`.

## Шарды

`ShardInfo`, `Handover`, `Plane`, `Sockets` (`crates/api/src/shard.rs`) — где запускается
inbound и как сокеты переходят к преемнику: [Runtime и шарды](../kernel/runtime.md).

## Идентичность и план

`ComponentId`, `ComponentKind`, `effective_tag` (`component.rs`), `Plan`, `Change` (`plan.rs`)
— [Граф](../kernel/graph.md), [План](../kernel/plan.md).
