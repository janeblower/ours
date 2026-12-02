[English](../../../architecture/contract/services.md) | Русский

# Сервисы

`crates/api/src/services.rs`.

`Services` — то, что модули публикуют друг для друга, пока строится конфигурация. Ключ — тип:
не больше одного значения на `TypeId`.

```rust
impl Services {
    fn new() -> Services;
    fn of<T>(value: Arc<T>) -> Services;
    fn insert<T>(&mut self, value: Arc<T>);          // заменяет прежнее значение типа
    fn get<T>(&self) -> Option<Arc<T>>;
    fn require<T>(&self) -> Result<Arc<T>, String>;  // "T is not available in this build"
}
```

Почему по типу, а не по имени: потребитель и так зависит от крейта поставщика ради типа, а
зависимость крейта обязывает указать модуль в `requires` ([requires](requires.md)) — значит,
поставщик в сборке есть и его юнит отработал раньше. Ошибка `require` возможна для сервиса,
который поставщик публикует не всегда (кеш-файл — только когда он включён); такой потребитель
берёт `get` и обходится без него.

## Где живут сервисы

| Кто публикует | Когда | Куда попадает |
| --- | --- | --- |
| ядро | в начале каждого `build()` | `Arc<DialTable>`, `Arc<Extensions>`, `OwnMark`, `ours_clock::Clock`, `QuicWindowBudget` |
| юниты модулей | `Unit::build`, в порядке модулей | сервисы этой конфигурации |
| фабрика диспетчера | один раз в `Instance::new` | сервисы экземпляра |

Сервисы конфигурации видят: `Build::services` следующих юнитов, `Context::services` фабрик
inbound/outbound/rule-set, `DnsContext::services`, `attach_services` у DNS, outbound'ов и
rule-set'ов. Снаружи — `Instance::service::<T>()`: сначала сервисы работающей конфигурации,
затем экземпляра. Таблица того, что публикуют модули, — [Юниты и сервисы](../kernel/units.md).

## Часто используемые

| Тип | Поставщик | Кто берёт |
| --- | --- | --- |
| `ours_api::DialTable` | ядро | юниты `ntp`, `subscriptions` |
| `ours_config::dial::Dialers` (`publish`/`dialers`) | `dial` | outbound'ы с блоком `dial` (`cx.dialer`), транспорты DNS, `subscriptions`, `adblock` |
| `ours_api::Extensions` | ядро | rule-set'ы `router` (`modules/routing/router/src/rule_set.rs`), `vless` (транспорт поверх QUIC), `shadowsocks` (`v2ray-plugin`: транспорт `ws`) |
| `ours_tls_options::Tls` | `tls` | HTTP-загрузки: remote rule-set'ы `router`, пробы `group`, `adblock`, `subscriptions`, бинарник (`fetch`, `check --fetch`); TLS над потоком: `http`, `mixed`, `anytls`, `trojan`, `vless`, `shadowtls`, `shadowsocks` (`v2ray-plugin`); `dns` (DoT, DoH), маскировка `hysteria2` |
| `ours_quic::tls::Factory` | `tls` (фича `quic`) | протоколы QUIC (`hysteria`, `hysteria2`, `tuic`), QUIC-транспорт (вариант `quic` точки `transport`, для `vless`), `dns` (DoQ, DoH3) |
| `ours_api::cache::Cache` (`publish`/`of`) | `cache` | группы, DNS, удалённые rule-set'ы (кеш может быть выключен) |
| `ours_dns_types::rules::Compiler` | `router` | `dns` — компиляция DNS-правил с условиями маршрута |
| `ours_api::dns::FakeRanges` | `dns` | `auto_nft` бинарника |
| `ours_dns_types::filter::Hook` | `adblock` | `dns` — фильтр клиентских запросов (`attach_services`) |
| `ours_api::dispatch::Vetoes` | `adblock` | ядро кладёт в `Routing::veto`; `dispatch` спрашивает его после правил |
| `ours_api::admin::Admin` | `adblock` | Admin API (`app/ui/src/api.rs`) — запросы `/api/v1/<модуль>/…` |
| `ours_mod_ntp::Ntp` | `ntp` | тесты; снаружи через `Instance::service` |
| `ours_tracker::Tracker` | `dispatch` | Admin API (`app/ui/src/api.rs`) |
