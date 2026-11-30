[English](../../../architecture/config/sections.md) | Русский

# Секции

Код: `crates/api/src/config.rs` (`Decoders::decode_section`, `SectionDecoder`),
`crates/native-config/src/entity.rs` (`section`), `crates/native-config/src/rules.rs`.

Секция — значение верхнего уровня (или подключ `route`), которое целиком принадлежит одному
модулю. Модуль объявляет её так:

```rust
Provide::Section { key: "ntp", kind: Some(ComponentKind::Ntp), decode: section }
// SectionDecoder = fn(node: &Node, scope: &dyn Scope) -> Result<Decoded>
```

Загрузчик отдаёт декодеру узел секции как он написан (со спанами) и `Scope` — доступ к
именам конфигурации. Результат кладётся в `Config::sections` под ключом секции; модуль
потом забирает своё значение по ключу: юнит — `Build::section::<T>(key)`, фабрика —
`sections.get::<T>(key)`.

## Кто владеет какой секцией

| Ключ | Модуль | Значение |
| --- | --- | --- |
| `log` | ядро (`own`) | `LogOptions`, вид `Log` |
| `reload`, `runtime`, `route` | ядро (`own`) | `ReloadOptions`, `RuntimeOptions`, `RouteOptions` |
| `admin` | Admin API (`app/ui`) | `AdminOptions` |
| `certificate` | `tls` | `CertificateOptions`, вид `Certificate` |
| `ntp` | `ntp` | `NTPOptions`, вид `Ntp` |
| `network_namespaces` | `dial` | `Vec<NetworkNamespace>`, `each(NetworkNamespace)` |
| `http_clients` | `router` | `Vec<HTTPClient>`, `each(HttpClient)` |
| `cache` | `cache` | `CacheFileOptions`, вид `Cache` |
| `dns` | `dns` | `DNSOptions` с частями, `gives`, `written` |
| `adblock` | `adblock` | `Options`, `hot()`, вид `Other("adblock")` |
| `subscriptions` | `subscriptions` | `Subscriptions` |
| `route.rules` | `router` | `Vec<Rule>`, вид `Route`, `written` |
| `route.default_http_client` | `router` | имя, `defaults: [HttpClient]` |

Карты по имени (`network_namespaces`, `http_clients`) превращаются в списки с `tag`
помощником `ours_config::tagged`: ключ становится `tag`, явный `tag` — ошибка.

## Подключи `route`

`rules::route` разбирает `route` так:

1. `rules` вместе с правилом-перехватчиком DNS и правилом из `final` собираются в один список
   и отдаются секции `route.rules` ([правила](rules.md));
2. rule-sets декодируются ([сущности](entities.md));
3. каждый оставшийся ключ `k`: если какой-то модуль рабочей области объявляет секцию
   `route.k` (`Decoders::knows_section`, включая не собранные), он декодируется как секция
   `route.k`; иначе остаётся в `route`;
4. остаток `route` вместе с `final` и `default_domain_resolver` от DNS декодирует ядро.

Так модуль добавляет свой ключ в `route`, не меняя ни загрузчик, ни `RouteOptions`. Пример —
`route.default_http_client` маршрутизатора.

## «Секция не собрана»

`Decoders` хранит, помимо декодеров сборки, таблицу `known`: `(точка, ключ, модуль)` всех
модулей рабочей области. Её генерирует `app/ours/build.rs` из констант `MODULE` в
исходниках и передаёт ядру (`Modules::with_known`). Когда ключа нет среди декодеров:

- ключ есть в `known` → ``"`dns` is not built in (feature `dns`)"``;
- ключа нет → ``"unknown `x`"``.

То же правило — для типов сущностей, вариантов блоков, источников rule-sets и условий правил
(`Decoders::left_out`, `Scope::left_out`). Подробно о точках — в
[контракте](../contract/README.md).

## Что секция может вернуть, кроме значения

`Decoded` секции несёт больше, чем блок сущности:

- `parts` — компоненты, на которые секция делится для reload (`whole`, `each` или вручную,
  как DNS: по серверу и маршрутизатор DNS);
- `defaults` — какие компоненты секция делает умолчанием своего вида
  (`route.default_http_client`);
- `gives` — блоки, которые секция отдаёт сущностям или другой секции (только DNS);
- `written` — спаны элементов списка, для позиций правил.

Подробно — [типы](contract-types.md), как их использует reload — [канонический вид](canonical.md).

## Порядок и видимость

Секции декодируются в фиксированном порядке [загрузки](loading.md). Секция видит не другие
секции, а только `Scope`: имена outbound'ов и групп, имена rule-sets, расширения точек.
Связь между секциями — через `Given` (DNS → `route`) и через `Part::reads` (сервер DNS
читает `route.dhcp_lease_files` для отпечатка).
