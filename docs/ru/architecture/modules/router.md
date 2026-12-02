[English](../../../architecture/modules/router.md) | Русский

# `router`

Правила маршрута, скомпилированные для быстрого сопоставления, rule-set'ы, по которым они
сопоставляются, правила DNS (их условия — те же) и анализ правил для `auto_nft`.

| | |
|---|---|
| Крейт | `ours-mod-router`, `modules/routing/router` |
| Feature бинарника | `router`; источники `rule-set-inline`, `rule-set-local`, `rule-set-remote`, `rule-set-binary`, `rule-set-dat`; условия `rule-conditions` (= все `rule-*` ниже + `rule-process`), `rule-metadata`, `rule-ip`, `rule-domain`, `rule-dns`, `rule-port`, `rule-network`, `rule-neighbor` |
| Features крейта | те же имена; `rule-set-remote` → `ours-http` + `ours-tls-options`; `rule-set-binary`, `rule-ip`, `rule-domain` → `ours-srs` (+ `regex`); `rule-set-dat` → `ours-geodat` + `rule-set-binary`; `sniff` → `ours-sniff/all` |

Условие или источник, выключенные feature, отклоняются при загрузке с понятной ошибкой
(тест `omitted_conditions_fail_after_full_schema_decoding` в `src/lib.rs`).

## `requires`

- `tls` — remote rule-set'ы скачиваются HTTP-клиентом с TLS из фабрики
  `ours_tls_options::Tls`, которую публикует модуль; от `ours-mod-tls` крейт не зависит.
- `cache` — remote rule-set хранится в файле кеша (`<scope>/rule-set/<tag>`), взятом через контракт
  (`ours_api::cache::of`); от `ours-mod-cache` крейт не зависит.

## `provides`

- `Provide::Rules(compile_section)` — компиляция `route.rules` (с хостом: без него правило с
  условием по интерфейсам отклоняется — правило, которое никогда не совпадёт, хуже ошибки).
- `Provide::RuleSets(build_rule_set)` — построение rule-set'ов; `Provide::RuleSet { key:
  "remote" | "file" | "inline" }` — источники.
- `Provide::Unit(DnsRules)` — кладёт в сервисы `ours_dns_types::rules::Compiler` (компилятор
  правил DNS — им пользуется модуль `dns`) и, с `rule-set-remote`, HTTP-клиентов загрузки
  (`remote::Clients`).
- `Provide::Point("conditions")` — условия правил; модули добавляют свои (`rule-process`).
  `Provide::Extension { point: "conditions", key: "dns" }` — чтение DNS-условий.
- Секции `http_clients`, `route.rules`, `route.default_http_client`; схемы `route`, `rule_sets`.

Синтаксис: [`route`](../../usage/config/route/README.md), [`rule_sets`](../../usage/config/rule-sets.md),
[`http_clients`](../../usage/config/http-clients.md).

## Зависимости

`ours-srs` (формат `.srs` и матчеры), `ours-sniff`, `ours-dns-types`, `ours-http`, `ours-net-info`,
`ours-net-sys`, `ours-tls-options`, `ours-api`, `ours-codec`, `ours-json`, `arc-swap`, `regex`.

## Устройство

- `src/lib.rs` — `compile*`, `Router` (реализует `ours_api::Rules`). Группировка условий как в
  `rule_abstract.go`: внутри группы — ИЛИ, группы — И; домены и адреса назначения — одна группа
  (`domain_suffix` ИЛИ `ip_cidr`). Rule-set из одного правила вливается в группы ссылающегося
  правила. `RuleNeeds` — что нужно найти до прохода (процесс, сосед и т. п.).
- `src/item.rs` — условия: домены в succinct trie, адреса в отсортированные диапазоны, порты в
  битовую карту.
- `src/rule_set.rs` — `RuleSet` за swap: обновлённый rule-set меняет правила на месте, правила,
  ссылающиеся на него, не пересобираются; локальный перечитывается при изменении файла; ошибка
  загрузки оставляет прежние правила. `Metadata` — какие виды условий в rule-set'е (по нему DNS
  выбирает режим), `Validator` не даёт обновлению сменить этот режим.
- `src/remote.rs` — remote: при старте из кеша или `initial_path`, иначе загрузка через outbound;
  затем каждые `update_interval` с `ETag`.
- `src/dns.rs` — правила DNS (`rule_dns.go` и проверки режима `dns/router.go`).
- `src/bypass.rs` — анализ для `auto_nft`: правила вычисляются в трёхзначной логике по ячейкам
  адресного пространства; `capture` — что захватывать, `analyze` — что можно обойти, `Answers`
  (`RealAnswers`) — какие DNS-ответы отдавать настоящими при `fakeip_for_direct: false`.
  Используется крейтом `ours-auto-nft` и бинарником.
- `src/dat.rs` — rule-set'ы из `geosite.dat` и `geoip.dat` V2Ray/Xray (`format: dat`): выбранные
  категории становятся правилами бинарного rule-set'а.
- `src/adguard.rs` — DNS-фильтры AdGuard как headless-правила, как их пишет `rule-set convert --type adguard`.
- `src/files.rs` — файлы rule-set'ов для команды `rule-set`: исходник в бинарный и обратно, AdGuard и dat
  в бинарный, какие правила файла совпадают с доменом или адресом.
- `src/syntax.rs`, `src/schema.rs`, `src/options/` — запись в нативной конфигурации, схема,
  типы опций.

## Тесты

`modules/routing/router/tests/`: `rules.rs`, `rule_sets.rs`, `dns_rules.rs`, `dns_router.rs`
(кейсы sing-box), `live.rs`, `rule_set_updates.rs`, `remote_rule_sets.rs`, `dns_live.rs`,
`dns_fakeip_label.rs`, `dns_reload.rs`, `rule_set_files.rs`, `references.rs`, `bench_cost.rs` (`--ignored`); пример
`examples/rules_walk.rs`.
