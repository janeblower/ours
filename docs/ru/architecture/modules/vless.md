[English](../../../architecture/modules/vless.md) | Русский

# `vless`

VLESS (sing-vmess `vless`, как в sing-box 1.14.4): inbound и outbound, поток
`xtls-rprx-vision`, UDP простыми пакетами VLESS или XUDP, серверная сторона mux.cool, VLESS
encryption Xray и мультиплексирование sing-mux.

| | |
|---|---|
| Крейт | `ours-mod-vless`, `modules/protocols/vless` |
| Features бинарника | `vless-inbound`, `vless-outbound` (`vless` включает обе); `mux-cool` → `ours-mod-vless/mux-cool`; `vlessenc` → `ours-mod-vless/vlessenc`; `mux-*` → одноимённая feature `ours-mod-vless` + модуль `mux` (`mux-xray` — клиент mux.cool) |
| Features крейта | `mux` (блок `mux`), `mux-smux`, `mux-yamux`, `mux-h2`, `mux-xray`, `mux-brutal`, `mux-padding` — включают `mux` и гейтят только код крейта (`ours-mod-mux` включают `mux-*` бинарника), `vlessenc` (`ours-vlessenc`), `mux-cool`, `tls` (реализация `ours-mod-tls` тестов), `unstable-ktls` (`ours-mod-tls` тестов) |

## `requires`

`dial`, `tls`, `transport`; с feature `mux` ещё и `mux` (константа `REQUIRES` зависит от
feature). Клиенты и серверы TLS даёт фабрика, которую публикует `tls` (`ours_tls_options::Tls`), транспорт
поверх QUIC (HTTP/3) — вариант `quic` точки `transport` (`ours_transport_api::Quic`, из
`Extensions`; без него — «a transport over QUIC needs the transport feature `quic`»);
мультиплексоры — ручки блока `mux` (`ours_api::mux`); крейт вызывает `ours-transport-api`.

## `provides`

- `Provide::Blocks`: inbound — `tls`, `transport` (+ `mux`); outbound — `tls`, `transport`
  (+ `mux`), `dial`.
- `Provide::Inbound { key: "vless", decode: inbound::decode }`, `Provide::Outbound { key: "vless" }`,
  схемы `inbounds.vless`, `outbounds.vless`.

Синтаксис: [`vless`](../../usage/protocols/vless.md).

## Зависимости

`ours-tls-options`, `ours-tls13` (тип потока TLS 1.3), `ours-transport-api`, `ours-vlessenc` (ML-KEM-768 +
X25519), `ours-net-sys`, `ours-bufpool`, `ours-api`, `ours-codec`, `ours-json`, `ring`, `arc-swap`.

## Устройство

- `src/protocol.rs` — запрос и ответ VLESS (`vless/protocol.go`), адреса в форме VMess.
- `src/conn.rs` — соединение как поток: запрос/ответ перед первыми данными, Vision по флоу.
  `Conn` различает голый TCP, TLS 1.3 модуля `tls` (`ours_tls13::KernelStream`, достаётся из
  `Stream::Spliced` раз на соединение; в процессе или в ядре) и прочее; `VlessStream`
  реализует `Splice` и пропускает splice в направлении, как только протокол с ним закончил.
- `src/vision.rs` — кадрирование XTLS Vision: первые пакеты в паддинге; когда внутренний TLS 1.3
  начинает слать данные приложения, сторона говорит «direct» и дальше пишет записи как есть,
  внешний TLS их не шифрует повторно. Граница direct — всегда между целыми TLS-записями:
  `write`, который начинается с данных приложения и обрывает последнюю запись, отдаёт в паддинг
  только целые записи, остаток уходит следующим `write` уже напрямую (Xray в таком случае
  продолжает паддинг, пока чтение не совпадёт с границами записей).
- `src/packet.rs` — UDP поверх потока: пакеты с длиной к одному назначению или XUDP (кадры
  mux.cool с адресом на пакет); пакеты, пришедшие, пока поток не может писать, уходят пачкой.
- `src/mux.rs` — сервер mux.cool (команда Mux): TCP-подпотоки и UDP-сессии, сколько угодно на
  соединении; feature `mux-cool`.
- `src/connector.rs` — `Connector` outbound'а для транспортов, которые сами ходят к серверам
  (загрузка XHTTP с другого сервера, HTTP/3 через вариант `quic`): набирает диалером outbound'а
  и строит TLS так же, как outbound.
- `src/inbound.rs`, `src/outbound.rs`, `src/options.rs`. Мультиплексирование outbound'а — обёртки
  `MuxClient::wrap` ручки блока `ours_api::mux::Client` (feature `mux`): sing-mux или клиент mux.cool Xray
  (`MuxClient::cool`, блок `mux: {xray: …}`, feature `mux-xray`); соединение к `v1.mux.cool` outbound открывает командой
  Mux без адреса, как Xray.

## Горячий путь и kTLS

С `ktls: {tx, rx}` (feature `unstable-ktls`) VLESS передаёт направление ядру, когда Vision
закончил в нём паддинг без перехода в direct (`poll_kernel_rx`/`poll_kernel_tx` в `conn.rs`);
после этого relay ведёт соединение как обычный сокет через splice.

## Reload

`inbound::decode` выносит `users` и `decryption` из холодной формы блока: reload применяет их на
месте (`hot_changed`, `encryption.reload`), inbound сохраняет сокеты, новые соединения проверяются
по новым пользователям. Включение или выключение шифрования (`vlessenc_enabled`) пересобирает inbound.

## Ограничения

`detour` inbound'а отклоняется; в XUDP — только один сеанс и только UDP; `packetaddr` с доменом
не поддерживается.

## Тесты

`modules/protocols/vless/tests/vless.rs` — TCP и REALITY, с Vision и без, kTLS; юнит-тесты в
`packet.rs`, `vision.rs`, `conn.rs`, `protocol.rs`.
