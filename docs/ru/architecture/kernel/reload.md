[English](../../../architecture/kernel/reload.md) | Русский

# Reload

`Instance::reload` (`crates/kernel/src/instance.rs`) и `DispatchControl::reload` диспетчера
(`modules/system/dispatch/src/lib.rs`). Запускают его: `SIGHUP`, изменение файлов с `--watch`,
обновление подписок и Admin API (`app/ours/src/main.rs`). Ошибка на любом шаге оставляет
работающую конфигурацию.

## Что пересобирается

[План](plan.md) между графами старой и новой конфигурации. Компоненты из `plan.unchanged`
(outbound'ы, rule-set'ы, правила `route`, inbound'ы) переиспользуются как объекты; всё
остальное строится заново. DNS-фабрика и юниты сами решают по плану.

Изменение только «горячих» частей блоков (что декодер модуля вынес из `cold`, например
пользователи inbound; блок `reload` целиком) не меняет отпечаток: inbound остаётся, ядро
вызывает `validate_hot(blocks)` при сборке и `hot_changed(blocks)` после переключения
маршрутизации. Это действует только на новые соединения.

DNS-фабрика возвращает прежний DNS как есть, если в плане нет изменений ни одного
`dns-server` и `dns` (`modules/dns/dns/src/module.rs`, `unchanged`): серверы, кэш, таблица
reverse-mapping и режим правил остаются тем же объектом. `attach_services` вызывается и для
него — так он получает новые сервисы, например фильтр `adblock`.

Секция может объявить свой вид компонента для плана. Правка `adblock` отображается как
обновление компонента `adblock`, а юнит применяет её при `commit`, заменяя фильтр через
`ArcSwap`. Секции, которые не объявляют компоненты, применяются их юнитами при `commit`.

## Последовательность

1. `build(config, previous = self)` — всё новое строится рядом с работающим, ничего не
   открывая. Ошибка — выход.
2. Новые rule-set'ы стартуют и становятся актуальными; новый DNS (`!Arc::ptr_eq`) — `start`.
3. Inbound'ы, которых нет среди переиспользуемых («retired»), делятся на:
   - **replaced** — у нового inbound'а тот же id и тип, та же `socket_identity` и та же
     `udp_listener_fragmentation` (`replaced_by`; inbound без адреса идентичности не сообщает,
     передавать нечего);
   - **closed** — остальные.
4. **closed** закрываются сразу и освобождают `Handover` — их адреса свободны до старта
   преемников.
5. Новые inbound'ы стартуют на каждом шарде; заменяющие — с `owned = false` и берут сокеты
   **replaced** ([Runtime](runtime.md)). При ошибке: открытое закрывается, **closed**
   открываются заново, новые rule-set'ы закрываются, маршрутизация не меняется.
6. **replaced** закрываются.
7. `Stage::commit` юнитов — после inbound'ов: заменяемый сервис работает, пока не запустился
   преемник.
8. `attach_services`, `DnsCell::set`, `dispatcher.reload(routing)` → `(closed, kept)`.
9. `DialTable::set` — таблица detour переключается вместе с маршрутизацией, не раньше: detour
   не должен разрешиться в outbound, который ещё не маршрутизируется или не был запущен.
10. `start` только новых outbound'ов (оставленные уже запущены), `close` старых, которых в новой
    конфигурации нет.
11. `hot_changed` переиспользованных inbound'ов с изменившимися блоками; закрытие старых
    rule-set'ов; замена состояния `Instance`.

Возвращается `Reloaded { plan, closed, kept }`.

## Живые соединения: политики

`ReloadPolicy` (`crates/api/src/options.rs`; секция `reload` — в `crates/config/src/options/reload.rs`): `reroute_changed` (по умолчанию), `keep`,
`close`. Источники по приоритету (`Policies::resolve`, `crates/api/src/dispatch.rs`):

1. `reload` из `route-options` правил, через которые прошло соединение;
2. блок `reload` outbound'а — сначала выбранного листа, затем объемлющих групп изнутри наружу;
3. блок `reload` inbound'а;
4. секция `reload.connections`.

`Dispatcher::reconsider` для каждого смаршрутизированного соединения заново обходит правила
нового `Routing` на сохранённых метаданных (`ours_route_api::walk::walk` — без сниффинга, с тем, что
насниффано в первый раз) и сравнивает новый лист с текущим по `Arc::ptr_eq` (переиспользованный
outbound — тот же объект):

- `keep` — остаётся, даже если outbound'а больше нет в конфигурации;
- `close` — закрывается;
- `reroute_changed` и правила теперь отказывают — закрывается;
- `reroute_changed` и outbound другой — пакетный поток с живым `Redirect` переводится на новый
  outbound (`Moved` в `ours-relay`), поток TCP закрывается.

Обновление rule-set'а на месте (`rule_set_updated`) — малый reload: пересматриваются только
соединения, у которых правила до решившего смотрят на этот rule-set; диспетчер увеличивает
`generation` и будит `rule_sets_changed` (по нему бинарник пересинхронизирует `auto_nft`).

## Без применения

- `Instance::preview_reload` — `build` и `DispatchControl::preview`: сколько соединений будет
  закрыто, оставлено, перенесено, с примерами. Новые rule-set'ы, DNS и пробы не стартуют —
  оценка предварительная. Использует Admin API.
- `ours check -c running.yaml --diff next.yaml` (`app/ours/src/diff.rs`) — строит
  оба графа, печатает план (`Added`/`Removed`/`Updated`/`DependencyChanged` с причинами или «no
  components change») и изменения настроенного выбора групп. Работающий процесс не
  опрашивается: ручной выбор из кеша и результаты проб не учитываются.
