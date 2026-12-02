[English](../../../architecture/modules/tls.md) | Русский

# `tls`

TLS так, как sing-box 1.14.4 собирает его из опций (`common/tls`): клиенты для outbound'ов и
загрузок, серверы для inbound'ов, хранилище корней. rustls с ring; собственный TLS 1.3
(`ours-tls13`) там, где rustls не подходит: uTLS-отпечатки, REALITY, фрагментация, kTLS.

| | |
|---|---|
| Крейт | `ours-mod-tls`, `modules/system/tls` |
| Feature бинарника | модуль всегда в списке; `tls` → `ours-mod-tls/implementation`, `unstable-ktls` → `ours-mod-tls/unstable-ktls`; `hysteria`, `hysteria2`, `tuic`, `dns-quic`, `dns-h3`, `transport-xhttp` → `ours-mod-tls/quic` |
| Features крейта | `implementation` (rustls, ring, `ours-tls13/implementation`, …), `unstable-ktls` (+ `ours-tls13/unstable-ktls`), `quic` (`ours-quic`: TLS для QUIC; включает `implementation`) |

## `requires`

Ничего. Модуль требуют все, кто строит TLS или берёт хранилище корней: `http`, `anytls`,
`shadowtls`, `trojan`, `vless`, `hysteria`, `hysteria2`, `tuic`, `router` (remote rule-set'ы),
`group` (пробы), `dns` (DoT/DoH/DoQ), `adblock`, `subscriptions`, `mixed`, `transport`,
`transport-xhttp` и `shadowsocks` с `v2ray-plugin`.

## `provides`

- `Provide::Unit(Store)` — одно хранилище `Certificates` на экземпляр (`OnceLock`). `build`
  готовит новые корни (`prepare`) и публикует фабрику TLS над хранилищем,
  `ours_tls_options::Tls` (`Tls::of(services)`): клиенты HTTP-загрузок и `available()`, их берут
  `ours-http`, `router`, `group`, `adblock` и `subscriptions`, и клиенты и серверы над потоком
  (`client`, `client_sealed` для ShadowTLS v3, `server`, `browser`), их берут `http`, `mixed`,
  `anytls`, `trojan`, `vless`, `shadowtls` и `v2ray-plugin` у `shadowsocks` — никто из них не называет
  этот модуль. С фичей `quic` публикуется и TLS для QUIC над тем же хранилищем,
  `ours_quic::tls::Factory`, его берут протоколы QUIC, QUIC-транспорт и `dns`. Самого хранилища в
  сервисах нет. `commit` подменяет корни
  и включает слежение за файлами; `close` останавливает слежение. Неудачный reload корни не трогает.
- `Provide::Point("tls")`, `Provide::Block { block: "tls", key: "inbound" | "outbound" }` —
  блок `tls` сущностей, его разбирает `ours_tls_options::block`: присутствие включает TLS, имя сервера — `sni`, `reality`,
  `utls`, `ech` — свои вложенные блоки; `reality.handshake.server` — `host:port`
  (`split_address`, без порта — ошибка). Поля, которые имеют смысл только вместе, — блоки
  (`GROUPED`): `fragment: {packet, record, fallback_delay}`, `ktls: {tx, rx}`,
  `spoof: {sni, method}`, у сервера `client_auth: {mode, certificate, certificate_path,
  public_key_sha256}`; `lowered` раскладывает их в плоские имена опций sing-box, а те же имена в
  конфиге отвергает с подсказкой (`` `kernel_tx` is `ktls.tx` ``).
- `Provide::Section { key: "certificate" }` — секция корней, один компонент.

Синтаксис: [блок `tls`](../../usage/blocks/tls.md), [`certificate`](../../usage/config/certificate.md).

## Зависимости

`ours-tls13` (свой TLS 1.3, REALITY, uTLS, kTLS — через `ours-ktls-sys`), `ours-net-sys` (слежение за
файлами), `ours-api`, `ours-codec`, `ours-json`, `rustls`, `tokio-rustls`, `ring`,
`x25519-dalek`, `arc-swap`, `base64` (ключи REALITY, base64url).

## Устройство

- `src/lib.rs` — общие части: `TcpTls` (`Own` — TLS 1.3 собственного потока, в процессе или в
  ядре; `Other` — старшие версии через rustls), предупреждения kTLS как у
  sing-box, версии/наборы шифров/кривые в терминах Go, PEM.
- `src/client.rs` — `Client` (`std_client.go`): движки rustls и `tls13` (uTLS/REALITY).
  `with_compatibility` — протокол сообщает, выгоден ли ему kTLS; `http`/`http_pool` — клиенты
  загрузок; `quic(alpn)` — конфигурация rustls для QUIC-протоколов (uTLS, REALITY, фрагментация,
  kTLS там отклоняются); `with_session_id` — свой session ID в ClientHello (только uTLS).
  `ClientStream::into_kernel` отдаёт поток, который relay может splice'ить.
- `src/server.rs` — `Server` (`std_server.go`), REALITY-сервер, перечитывание сертификата,
  ключа и CA при изменении файлов.
- `src/roots.rs` — `Certificates`: корни, по которым клиенты проверяют серверы; файлы и
  каталоги перечитываются при изменении.
- `src/contract.rs` — типажи контракта: `TlsClient` для `Client`, `TlsServer` для `Server`,
  `ours_tls_options::TlsFactory` для `Certificates`. Над TCP TLS 1.3 собственного потока
  возвращается как `Stream::Spliced(KernelStream)`, старшие версии — как `Stream::Boxed`; `trojan` и
  `vless` достают `ours_tls13::KernelStream` из потока раз на соединение (Vision, kTLS).
- `src/module.rs` — `MODULE` и юнит `Store`; `src/certificate.rs` —
  опции секции.
- `src/quic.rs` (`quic` + `implementation`) — `ours_quic::tls::QuicTls` для `Certificates`:
  конфигурации `Client::quic`/`quic_chrome` и `Server::quic` как `ClientTls`/`ServerTls`.
- `src/disabled.rs` — сборка без `implementation`: типы сохранены, рукопожатие падает до
  открытия сокетов, потоки — необитаемые типы (интерфейс splice остаётся).

## kTLS

С `unstable-ktls` ключи TLS 1.3 после рукопожатия передаются ядру (`ktls.tx`/`ktls.rx`, в опциях `kernel_tx`/`kernel_rx`), и relay
переносит данные как по обычному сокету. Без feature `kernel_*` отклоняются на сборке клиента
или сервера («kTLS is not built in»). Протоколы с Vision (VLESS) включают kTLS направления, когда
Vision заканчивает паддинг.

## Тесты

`modules/system/tls/tests/`: `handshake.rs` (клиенты и серверы из опций sing-box через pipe),
`ktls.rs` (kTLS на loopback, KeyUpdate, `record_size_limit`, предупреждения; нужен модуль ядра
`tls`), `reality.rs`; юнит-тесты в `roots.rs`, `disabled.rs`. Тесты блока — в
`crates/tls-options/src/block.rs`.
