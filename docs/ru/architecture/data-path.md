[English](../../architecture/data-path.md) | Русский

# Путь данных

Как принятое соединение доходит до исходящего и как по нему идут данные.

```text
inbound (модуль протокола, свой шард)
   │  Metadata + Stream | PacketConn
   ▼
Dispatch::route_stream / route_packet / connect      modules/system/dispatch
   │  tracker.register → задача tokio на том же шарде
   ▼
route(): fake-ip → enrich → обход правил ── Sniff ──► ours-sniff (peek/read)
   │                                    └─ Resolve ─► Dns::lookup
   ▼  Decision
Routing::outbound → Outbound::resolve_group (заморозка группы)
   │  tracker.routed
   ▼
Outbound::connect_stream / connect_packet → Dialer (ours_api::dial, ours-mod-dial) → detour | сокет
   ▼
ours-relay: relay_stream (copy/splice) | relay_packet (Moved)
```

## Inbound

Inbound (трейт `ours_api::Inbound`, `crates/api/src/adapter.rs`) запускается ядром на каждом шарде
(`Inbound::start`, см. [Runtime](kernel/runtime.md)): слушающие сокеты одной reuseport-группы.
Принятое соединение до разбора протокола уходит наименее загруженному шарду
(`ours_runtime::balance`) и живёт на нём до close. Inbound сам разбирает свой протокол,
заполняет `Metadata` (`crates/api/src/session.rs`: id, тег и тип inbound, сеть, источник,
назначение, пользователь в `Learned`) и отдаёт диспетчеру:

- `route_stream(stream, metadata)` — TCP-подобный поток;
- `route_packet(conn, metadata, idle)` — пакетный поток с таймаутом простоя (по умолчанию
  `UDP_TIMEOUT` = 300 с, sing-box `udp_timeout`);
- `connect(metadata)` — маршрутизировать и соединиться, но вернуть поток вызывающему без relay
  (HTTP-прокси с несколькими запросами в одном соединении);
- `inject(tag, stream, source)` — передать поток другому inbound как его `detour`.
- `inject_packet(tag, conn, source)` — то же для потока датаграмм.

Inbound, читающий пакеты всех клиентов из одного сокета (`tproxy`, `shadowsocks`, `direct`),
раскладывает их по потокам через `ours_relay::udpnat::UdpNat` (`crates/relay/src/udpnat.rs`):
первый пакет от источника открывает поток (`push` возвращает новый `PacketConn`, который inbound
отдаёт в `route_packet`), следующие попадают в его очередь. `udp_mapping` решает, входит ли
назначение в ключ потока, `udp_filtering` — кто может отвечать, `udp_nat_max`
(по умолчанию `ours_config::defaults::UDP_NAT_MAX` = 4096) ограничивает таблицу: новый поток
вытесняет самый давно молчащий.

Транспорт с сессиями (`accept_session`: HTTP/2 у `grpc`, `http`, `xhttp`) отдаёт inbound'у
потоки сессии по одному, и `vless`/`trojan` обслуживают каждый своей задачей на шарде, где в
этот момент работает драйвер сессии (`Connection::shard`, `balance::spawn_at`).
Драйвер сессии запущен через `balance::spawn_movable` и с насыщенного шарда может переехать на
свободный (`runtime.stream_placement`, [Runtime](kernel/runtime.md)); то же у клиента. Поток
HTTP/2 (`ours_h2::Stream`) — `Send`: состояние сессии за `Mutex`, пробуждения — `Waker`'ы tokio,
работающие между потоками исполнения; принятые DATA — срезы пуловых буферов драйвера, которые
relay освобождает на своём шарде, и они возвращаются в кэш шарда драйвера.

## Диспетчер

Единственная реализация — модуль `dispatch` (`modules/system/dispatch/src/lib.rs`,
[описание модуля](modules/dispatch.md)). Он держит `ArcSwap<Routing>` — снимок того, по чему
маршрутизировать (правила, outbound'ы по тегу, `final`, политики reload, DNS, `Host`, inbound'ы
по тегу); reload подменяет снимок целиком.

Для каждого соединения:

1. `tracker.register` — запись в трекере до запуска задачи (abort-handle задачи кладётся прямо
   в запись). Пока соединение не смаршрутизировано, reload и статистика его не видят.
2. `translate_fake_ip` — fake-адрес назначения заменяется доменом, для которого он выдан;
   неизвестный fake-адрес закрывает соединение. С `reverse_mapping` узнаётся домен реального
   адреса.
3. `enrich` — поиск процесса и соседа (MAC, hostname) делается, только если правила этого
   требуют (`Rules::needs`); процесс ищется только для локального источника.
4. Обход правил: `step` (`crates/route-api/src/walk.rs`) идёт по правилам до действия,
   которому нужны данные соединения:
   - `Step::Sniff` — `sniff_with`: для TCP-сокета данные только просматриваются (`peek`), чтобы
     остаться в сокете для splice; иные потоки читаются и данные возвращаются в начало
     (`Prefixed`), пакеты копятся в очереди (`Queued`). Таймаут по умолчанию 300 мс;
   - `Step::Resolve` — `Dns::lookup` домена назначения для следующих правил;
   - `route-options` меняют метаданные (override адреса/порта, `udp_timeout`, политика reload,
     сетевая стратегия) и обход продолжается; `route`, `reject`, `hijack-dns` его завершают; без
     решения — `Decision::Default` (`route.final` или первый outbound).
5. `Routing::outbound` берёт outbound по тегу и вызывает `Outbound::resolve_group`: группа
   (`modules/routing/group`, [group](modules/group.md)) возвращает `Pinned` — свой выбор,
   замороженный для этого соединения (вложенные группы — рекурсивно).
6. `tracker.routed` — соединение показывается в трекере с outbound'ом. Если за время
   сниффинга `Routing` сменился или обновился rule-set (счётчик `generation`), обход повторяется
   по новому снимку с тем, что уже насниффано.

`hijack-dns` отдаёт соединение DNS-модулю (`Dns::exchange`): поток — запросы с длиной впереди,
пакеты — по одному. В трекере такое соединение числится за служебным outbound'ом `dns-out`.
`reject` (`block`) закрывает поток сбросом (RST), `drop` — без RST; `reply` для TCP и UDP не
поддерживается: поток закрывается без RST, в журнал пишется ошибка.

## Outbound и dial

`Outbound::connect_stream`/`connect_packet` реализует модуль протокола. Сокеты он открывает через
`ours_api::dial::Dialer`, который строит модуль `dial` (`ours_mod_dial::Dialer`,
`modules/system/dial/src/lib.rs`, [dial](modules/dial.md)) — единое место
для `detour`, `netns`, bind, `routing_mark`, сетевой стратегии:

- с `detour` соединение передаётся outbound'у из `DialTable` (таблица тегов текущей
  конфигурации, подменяется при reload); петли detour ловятся стеком тегов в task-local;
- без `detour` адреса резолвятся через `DnsCell` (DNS текущей конфигурации), к адресам из DNS
  подключение идёт параллельно (`connect_parallel`), к заданному IP — по очереди; интерфейсы
  выбирает `Host` по сетевой стратегии, с отложенным fallback.

Для пакетного потока, у которого маршрутизация поменяла назначение (fake-ip, override),
диспетчер оборачивает клиентскую сторону в `Translated`: ответы приходят клиенту «от» адреса,
на который он слал.

UDP-over-TCP (`crates/uot`) — кадрирование sing v1/v2 для протоколов, несущих пакеты в потоке к
магическому назначению; используют socks inbound/outbound.

## Relay

`ours-relay` (`crates/relay/src/lib.rs`):

- `relay_stream` — оба направления в одной задаче; каждое копируется через буфер из пула
  (буфер берётся только когда есть данные) до момента, когда оба конца — сокеты, в которые
  процессу не нужно смотреть (TCP, kTLS, протокол закончил кадрирование, `Stream::Spliced`);
  дальше — `splice` в ядре. Каждый конец сообщает форму буфера, в которой он сейчас читает или
  пишет (`Splice::read_form`/`write_form`, `ReadForm`/`WriteForm` в `ours-net-sys`), а путь для пары
  выбирает одна таблица релея (`route`); см. [ours-relay](crates/relay.md#формы-буфера).
  Через TLS в процессе копируется по 256 КиБ (`copy_buffer_size`):
  шестнадцать записей на системный вызов, а принятые записи открываются прямо в буфере релея
  (`ReadForm::Ranges`) и уходят одним `writev` по кускам (до 64 кусков и 256 КиБ: кусок
  QUIC — один пакет, `ReadForm::Pieces`). Поток, который берёт буферы целиком
  (`WriteForm::Owned`: QUIC, HTTP/2, XHTTP), получает буфер чтения без копии. Из TCP в свой
  TLS (`WriteForm::Records` с `write_from`: `Stream::Spliced` поверх TLS, VLESS без паддинга Vision) релей читает `readv`
  прямо в слоты записей TLS, и они запечатываются на месте — открытый текст не копируется.
  Так же поток HTTP/2 поверх своего TLS (gRPC, `http`): `readv` идёт прямо в кадры DATA,
  разложенные по записям TLS (`ours_h2::Frames`, место под заголовки записи, кадра и
  префикс сообщения gRPC), драйвер сессии отдаёт буфер TLS (`WriteRecords::poll_write_records`), и тот
  запечатывает записи там, где они лежат; без своего TLS — прежний буфер на 64 КиБ;
- `relay_packet` — пакеты в обе стороны до ошибки или `idle` без пакетов. Outbound-сторона —
  `Moved`: reload может прислать через `Redirect` (`ours-tracker`) новый outbound, поток откроет
  соединение через него и продолжит, сохранив NAT-запись и клиента.

Таймаут UDP-потока: `udp.timeout` из правила (`udp_timeout` в опциях), иначе таймаут sing-box для протокола
(сниффанного или угаданного по порту), но не больше `idle` от inbound (`walk::udp_timeout`).

## Tracker

`ours-tracker` (`crates/tracker/src/lib.rs`) — таблица живых соединений, разбитая на полосы по id,
чтобы шарды не дрались за один лок. Запись хранит метаданные, outbound, abort-handle задачи и,
для пакетных потоков, `Redirect`. Запись удаляется, когда падает её `Tracked` (или `Guard` у
`connect`). Reload проходит по трекеру (`Dispatcher::reconsider`) — см.
[Reload](kernel/reload.md). Диспетчер публикует трекер сервисом (`Arc<Tracker>`), его читает
Admin API (`Monitor`, счётчики, трассы правил).
