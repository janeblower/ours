[English](../../../architecture/config/nesting.md) | Русский

# Вложенность и общие блоки

Правила формы, по которым пишется каждый ключ нативного конфига. Новое поле проверяется по ним
до того, как попадёт в декодер и схему.

## Зависимое поле — уровнем ниже

Если поле имеет смысл только вместе с соседом, оно пишется внутри него, а не рядом с префиксом:

| Вместо (sing-box, Xray) | У нас |
|---|---|
| `tls` рядом с `vless` | `vless: {…, tls: {…}}` — `tls` берут не все протоколы |
| `update`, `via` рядом с `remote` | `remote: {url, update, via}` — есть только у загрузки |
| `kernel_tx`, `kernel_rx` | `ktls: {tx, rx}` |
| `server_ports`, `hop_interval` | `hop: {ports, interval}` |
| `udp_relay_mode` + `udp_over_stream` | `relay: native \| quic \| stream` — взаимоисключающие становятся одним полем |
| `sc_max_each_post_bytes`, … | `posts: {max_bytes, …}` |

Плоское имя эталона не принимается: ошибка называет, куда поле переехало
(`` `kernel_tx` is `ktls.tx` ``). Так у каждого поля одно написание. Типы опций общих блоков
(`tls`, `dial`, `listener`, `route.dial`) сами имеют родные имена и вложенность, так что эти блоки
декодируются как написаны; подсказки — таблицы одних плоских имён.

## Вид — ключ

Где блок выбирает вариант, вариант — ключ блока, без поля `type`: `transport: {ws: …}`,
`obfs: {salamander: {password}}`, `mux: {smux: …}`. Поле `type` внутри — ошибка
(`` the kind is the key, no `type` ``). Разбор — `config::unkind`, `variant_block`.

## Общие блоки зависят от стороны, но не от протокола

Общий блок (`tls`, `transport`, `mux`, `dial`, `listener`, `tcp`, `udp`, `quic`, `reload`) имеет
одну форму у всех протоколов, которые его берут. Различаться он может только по стороне:

| Блок | Inbound | Outbound | Правило (`do: options`) |
|---|---|---|---|
| `tls` | `client_auth`, сертификат сервера | `client`, `utls`, `spoof`, `fragment` | `fragment`, `spoof` |
| `udp` | `timeout`, `fragment` | `fragment` | `timeout`, `connect`, `disable_domain_unmapping` |
| `tcp` | `fast_open`, `multi_path`, `keep_alive` | то же | — |
| `quic` | одно и то же у `hysteria`, `hysteria2`, `tuic` | то же | — |

Модуль протокола решает только, берёт ли он блок целиком (`Provide::Blocks`, `decoders.takes`);
форму блока он не меняет. Где смысл поля совпадает, имя одно и то же на всех сторонах
(`udp.timeout` у inbound и в правиле).

То, что есть только у одного протокола, пишется в его блоке под своим именем, а не внутри общего
блока: `nat` у `tproxy`, `relay` у `tuic`, `udp_over_tcp` у `socks` и `shadowsocks`, `fallback`
у `trojan`, `handshake` у `shadowtls`.

## Где лежат общие блоки

- Внутри блока протокола — блоки, которые берут не все протоколы: `tls`, `transport`, `mux`,
  `quic`. Загрузчик вынимает первые три (`PROTOCOL_BLOCKS` в `entity.rs`); `quic` — член
  типа опций протокола (`QUICOptions`), декодер которого отвергает его плоские имена рядом с ним
  (`nested(…, "quic", QUIC)`).
- Рядом с протоколом, на уровне сущности, — блоки сокета и жизненного цикла: `dial` у outbound,
  `listener` у inbound, `reload`. Адрес остаётся в протоколе: `server` у outbound,
  `listen` у inbound.
- `tcp` и `udp` — внутри `dial` и `listener`.

## Значения по умолчанию

Настройку `dial` можно задать на трёх уровнях; побеждает ближайший к выходу:

1. свой `dial` выхода;
2. `outbounds.defaults.dial` — шаблон для выходов, сливается по полям;
3. `route.dial` — для всех сокетов ядра, включая DNS-upstream'ы и загрузку rule-set'ов.

Правила слияния `outbounds.defaults` — [сущности](entities.md#outboundsdefaults).

## Код

- `ours_config` (`crates/config`): `ungroup` (блок протокола → плоские имена опций, отказ на
  плоские имена), `unkind`, `override_address`, `cache`, таблицы `INTERFACES` (опции правила) и
  `QUIC`; `dial_members`, `listener_block`, `route_dial` и `flat` отвергают плоские имена sing-box
  общих блоков (`DIAL_FLAT` и подобные в `blocks.rs`).
- `ours_config::options`: типы общих блоков — `Tcp`, `KeepAlive`, `Interfaces`, `Bind`,
  `Listener`, `RouteDial`; `ours_tls_options`: `Fragment`, `Ktls`, `Spoof`, `ClientCertificate`,
  `ClientAuth`.
- `ours_config::schema`: `grouped`, `kinded`, `replaced`, `dial`, `listener_block`, `tcp`,
  `route_dial`, `cache` — та же форма в JSON Schema, по этим типам.
- `crates/native-config/src/entity.rs`: `split_entity` (блоки внутри протокола), `listener`
  (блок `listener` входа).
