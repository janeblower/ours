[English](../../../architecture/contract/options.md) | Русский

# Опции контракта

`crates/config/src/options/` (`ours_config::options`), значения из сигнатур трейтов — `crates/api/src/options.rs` (`ours_api::options`), и `crates/config/src/defaults.rs`
(`ours_config::defaults`).

В контракте лежат только типы опций, которые читают ядро или больше одного модуля. Опции,
нужные одному модулю, живут в его крейте (`ours_mod_vless::options`, `ours_mod_group::options` …).
Типы описаны с `#[derive(Options)]` (`ours-codec`): декодирование из узла YAML/JSON с позициями,
каноническое кодирование для отпечатков ([Граф](../kernel/graph.md)) и сбор ссылок
(`References`, атрибут `#[config(reference = "outbound")]` и т. п.).

| Файл | Типы | Кто читает |
| --- | --- | --- |
| `route.rs` | `RouteOptions` — `route` без правил и rule-set'ов: `final`, `find_process`, `find_neighbor`, `dhcp_lease_files`, `auto_detect_interface`, `default_interface`, `default_mark`, `default_domain_resolver`, `default_network_strategy`/`type`/`fallback_*` (в конфиге — `route.dial`, `config::route_dial`), `default_http_client` | ядро (декодирует сам), `Host`, dialers |
| `reload.rs` | `ReloadOptions { connections }`, `ReloadPolicy` (`reroute_changed`, `keep`, `close`) | ядро, диспетчер ([Reload](../kernel/reload.md)) |
| `log.rs` | `LogOptions` | ядро (секция `log`), логгер бинарника |
| `dial.rs` | `DialerOptions`, `AbstractDialerOptions`, `DomainResolveOptions` | `dial` и протоколы, DNS-транспорты, NTP |
| `listen.rs` | `ListenOptions`, `ServerOptions`, `UDPNATBehavior`, `UDPTimeoutCompat`, `StubOptions` (тип без опций) | inbound'ы протоколов |
| `tls.rs` | `InboundTLSOptions`, `OutboundTLSOptions` и контейнеры, REALITY, ECH, uTLS, `CurvePreference`, `ClientAuthType` | `tls`, протоколы, `subscriptions` |
| `v2ray_transport.rs` | `V2RayTransportOptions` и варианты (`HTTP`, `Websocket`, `QUIC`, `GRPC`, `HTTPUpgrade`, `XHTTP`, `XHTTPMuxOptions`) | модули `transport-*`, подписки |
| `multiplex.rs` | `InboundMultiplexOptions`, `OutboundMultiplexOptions`, `BrutalOptions` | `mux`, протоколы |
| `cache.rs` | `CacheFileOptions`, `file_options(sections)` — опции файла секции `cache` | `cache`, `dns`, `group`, `router`, `subscriptions` |
| `udp_over_tcp.rs` | `UDPOverTCPOptions` | outbound'ы с `udp_over_tcp`, схема (`schema::outbound`) |
| `http.rs` | `HTTPClient`, `HTTPClientOptions` (тег или опции на месте), `HTTP2Options`, `QUICOptions` | `router` (`http_clients`, удалённые rule-set'ы), загрузки |
| `direct.rs` | `DirectInboundOptions`, `DirectOutboundOptions` | `direct`; ядро для неявного `direct` |
| `fwmark.rs` | `FwMark` — число или строка в любой базе `strconv.ParseUint`, кодируется в hex | `route.default_mark`, `routing_mark` |
| `types.rs` | `NetworkList`, `DomainStrategy`, `DNSQueryType` и др. | разные |

## Опции и фабрика набора

`ours_config::dial` (`crates/config/src/dial.rs`) понижает блок `dial` компонента: `DialOptions`
(`from_abstract`, `from_options*`), `options(blocks)` с `domain_resolver`, который добавляют правила
DNS (`RESOLVER`), и `namespaces(services)`. Там же фабрика, которую публикует модуль `dial`, — трейт
`Dialers` (`dialer`, `with_detour`), `publish`, `dialers(services)` — и `DialerContext` (`dialer`,
`dialer_of`), строящий диалер outbound'а из его `Context`. Сам диалер — `ours_api::dial::Dialer`
контракта, поэтому `ours-mod-dial` модули не называют.

## Значения по умолчанию расширений

`ours_config::defaults` — значения для полей расширений этой реализации, которые не заданы в
конфигурации. Лежат рядом с опциями, а не в применяющих их крейтах: их читают несколько
крейтов (`ours-relay`, `group`, `subscriptions`, `cache`, `transport-xhttp`).

| Константа | Значение | Смысл |
| --- | --- | --- |
| `UDP_NAT_MAX` | 4096 | потоков на inbound при пустом `udp_nat_max` (нижняя граница диапазона sing-box, влезает в маленький роутер) |
| `FAKEIP_FLUSH_INTERVAL_SECS` | 1 | как долго копить выданные fake-адреса перед записью в кеш |
| `GROUP_TEST_URL`, `GROUP_TEST_INTERVAL_SECS`, `GROUP_IDLE_TIMEOUT_SECS`, `GROUP_TOLERANCE_MS`, `GROUP_SAMPLES`, `GROUP_MAX_FAILURES`, `GROUP_STICKY_TTL_SECS`, `FALLBACK_RECOVERY_SUCCESSES` | | пробы и выбор в группах `urltest`/`fallback` |
| `XHTTP_*` | | режим, версия HTTP, размеры POST, паддинг и `xmux` транспорта `xhttp` |

## Прочие общие значения

- `ours_api::dispatch::UDP_TIMEOUT` — 300 с, `udp_timeout` sing-box по умолчанию.
- `ours_api::route::Sniff::DEFAULT_TIMEOUT` — 300 мс (`C.ReadPayloadTimeout`).
