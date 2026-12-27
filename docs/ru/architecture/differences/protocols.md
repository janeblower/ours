[English](../../../architecture/differences/protocols.md) | Русский

# Протоколы

Эталон: `include/registry.go` sing-box v1.14.4 и `proxy/` Xray. У нас: модули
`modules/protocols/*`, список сборки — `app/ours/src/modules.rs`. Тип, которого нет ни в
одном модуле, — ошибка ``unknown inbound type `x` ``.

## Отсутствующие типы

| Что | Эталон | Оценка |
|---|---|---|
| Вход и выход `vmess` | sing-box, Xray | не доделано: самый частый протокол в подписках, который мы пропускаем |
| Вход и выход `naive` | sing-box | редко нужно: выход в эталоне требует Chromium-стека |
| Вход и выход `snell` | sing-box 1.14 | редко нужно: закрытый протокол Surge |
| Выход `ssh` | sing-box | редко нужно |
| Выход `tor` | sing-box | редко нужно: тянет tor-клиент |
| Выход `bridge`, вход `cloudflared` | sing-box 1.14 | редко нужно |
| Endpoint'ы `tailscale`, `openconnect`, `openvpn` | sing-box 1.14 (секция `endpoints`) | редко нужно; `wireguard` есть, см. ниже |
| Вход и выход `wireguard` Xray | Xray | — (есть endpoint `wireguard` в форме sing-box) |
| Endpoint'ы `masque-client`, `masque-server` (CONNECT-IP, RFC 9484) | sing-box 1.15-alpha.7; выход и транспорт `masque` в Xray v26.9.30 | редко нужно: нужен L3-стек, как для `tun` |
| Вход и выход `tailcat` (WireGuard через DERP без control plane Tailscale) | sing-box 1.15-alpha.5 | редко нужно |
| Выход `wireguard` (старый) | заглушка в sing-box, удалён | мусор: заменён endpoint'ом |
| ShadowsocksR | заглушка в sing-box, удалён в 1.6 | мусор |
| Выход `dns` | удалён в sing-box 1.12 | мусор: у нас `to: hijack-dns` |
| `selector`, `urltest`, `block` как outbound | sing-box | — (дизайн: [группы](groups.md), `to: block`, см. [design.md](design.md)) |
| Xray `dokodemo-door`/`tunnel` | Xray | — (это делает вход `direct`) |
| Xray `freedom`, `blackhole`, `loopback` | Xray | редко нужно: `loopback`; `freedom` и `blackhole` — это `direct` и `to: block` |
| Xray reverse: `bridge`/`portal` и `reverse` у пользователя и выхода VLESS | Xray (`infra/conf/vless.go`) | редко нужно |

## Общие поля входов

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `detour`: вход, который принимает чужое соединение | **частично**: `shadowsocks`, `socks`, `trojan`, `vless`; у эталона ещё `http`, `mixed` (`TCPInjectableInbound`), у нас — ``this inbound cannot be a detour`` | `Inbound::inject` в `modules/protocols/*/src/inbound.rs`, `crates/proto/src/socks/inbound.rs` | не доделано |
| `detour` UDP-потока | **иначе**: у эталона нет `UDPInjectableInbound`, поток отбрасывается (``inbound detour is not UDP injectable``); у нас его принимают `shadowsocks` и `direct`, остальные — ``this inbound cannot be a UDP detour`` | `Inbound::inject_packet`; `tests/e2e/scenarios/detour` (только ours) | — |
| `netns` у `tproxy` | **иначе**: каждый сокет ответа UDP (по одному на адрес назначения потока) создаётся отдельным потоком, вошедшим в пространство имён; `auto_nft` с `netns` — ошибка: правила ставятся в пространстве самого процесса | `libs/net-sys/src/tproxy.rs`, `crates/relay/src/tproxy.rs` | — |
| Пакеты, пришедшие в новый UDP-поток до открытия сессии выхода | **иначе**: ждут в очереди потока (до 256 пакетов и 256 КиБ) и уходят, когда она откроется; эталон (`udpnat2` в sing) может их отбросить | `crates/relay/src/udpnat.rs`; `expect_udp_start` в `tests/e2e/run.sh` (только ours) | — |
| `shadowtls` v3: ClientHello без имени сервера | **иначе**: уходит на handshake-сервер по умолчанию, как любое соединение не клиента; эталон закрывает его, чего не делает ни один TLS-сервер | `modules/protocols/shadowtls/src/inbound.rs`; `app/ours/tests/handshake.rs` | — |
| `shadowtls`: чужак, переданный handshake-серверу | **иначе**: отпускается после 5 минут без байта в обе стороны и при закрытии входа, как посетитель REALITY; маршрутизацию не проходит — его соединение с сервером уже открыто посреди рукопожатия (у эталона нет ни того, ни другого) | `modules/protocols/shadowtls/src/inbound.rs` | — |
| `shadowtls` v2: handshake-сервер закрыл соединение раньше, чем клиент себя доказал | **иначе**: клиент получает его FIN, как от любого сервера; эталон держит клиента открытым, пока тот что-нибудь не пришлёт | `modules/protocols/shadowtls/src/inbound.rs`; `app/ours/tests/handshake.rs` | — |
| `shadowtls` v2, выход: записи, которые handshake-сервер шлёт после рукопожатия (тикеты сессий, настройки HTTP/2) и которые переданы раньше первых данных клиента | **иначе**: узнаются по ключам TLS и пропускаются; эталон принимает их за данные и рвёт соединение | `modules/protocols/shadowtls/src/v2.rs` (`Leftover`); `app/ours/tests/handshake.rs` | — |
| `shadowtls` v2, выход: возобновление сессий | **иначе**: тикеты handshake-сервера используются, и повторное соединение с сайтом возобновляет сессию, как у браузера; у эталона нет кэша сессий, каждое рукопожатие полное | `modules/protocols/shadowtls/src/v2.rs`; `app/ours/tests/handshake.rs` | — |
| `shadowtls` v2, выход: сеть разрезала запись, на которой кончилось рукопожатие | **иначе**: клиент дочитывает до конца записи вместе со всем, что пришло с ним, и доказывает себя суммой в этом месте; эталон берёт сумму там, где остановился, а остаток записи читает как заголовок и рвёт соединение. Сервер эталона знает только суммы на концах своих отправок: если одна из них несёт конец этой записи и что-то ещё и доходит до клиента по частям, он по-прежнему может принять клиента за чужака | `modules/protocols/shadowtls/src/v2.rs` (`connect`) | — |
| `shadowtls` v2, вход: записи, которые handshake-сервер прислал раньше первых данных клиента | **иначе**: клиент узнаётся по сумме на конце любой из последних 16 записей и получает остаток записи, начало которой ему уже ушло; эталон знает только суммы до и после своей последней отправки. Формат на проводе тот же | `modules/protocols/shadowtls/src/v2.rs` (`Relayed`); `app/ours/tests/handshake.rs` | — |

## Ответ чужому клиенту на входах с TLS

Входы `trojan`, `vless` и `anytls` без `fallbacks` и REALITY отвечают соединению, которое прошло
TLS, но не оказалось их клиентом, как Caddy 2 без сайта для этого имени (Go `crypto/tls` и
`net/http` — ближе всего к нашему стеку). sing-box в `N.CloseOnHandshakeFailure` молча шлёт
`close_notify` и RST — так не закрывает соединение ни один веб-сервер, и зонд по этому узнаёт
прокси. Намеренное отличие: код — `crates/proto/src/decoy.rs`, проверка —
`tests/e2e/bin/tls_close.py` в сценариях `trojan`, `anytls`, `tls-fragment` только для ours
(на sing-box пропускается).

| Что | Статус | Где | Оценка |
|---|---|---|---|
| ALPN | **есть**: без `alpn` и транспорта вход предлагает `h2, http/1.1`, как Caddy; клиент, предлагающий только другие протоколы, не проходит рукопожатие, как и у Go | `decoy.rs` (`offer_alpn`) | — |
| Рукопожатие TLS | **есть**: полёт сервера — как у Go 1.26 `crypto/tls`, байт в байт, кроме случайного (сверено со снятым, TLS 1.3 и 1.2): расширения в порядке Go, запись на каждое сообщение рукопожатия, шифр выбирается как у Go, один тикет сессии длины и срока Go, в первом полёте, как у Go (если запрошен сертификат клиента — после него), без идентификаторов сессий TLS 1.2 — через наш форк rustls ([сборка](../build.md#форк-rustls)). **Иначе**: содержимое тикета и рукопожатие по нему — rustls (сверено только число записей в каждом полёте); с клиентскими сертификатами длины CertificateRequest и тикета не как у Go, а тикет ждёт Finished клиента, а не только его CertificateVerify; QUIC оставляет хранимые сессии rustls (они нужны его ранним данным) | `modules/system/tls/src/server.rs` (`tests`) | — |
| HTTP/1-запрос | **есть**: пустой `200`, `Server: Caddy`, `Date`, `Content-Length: 0`, keep-alive; на `CONNECT` — без длины и с закрытием; сверено с Caddy 2.11.9 | `decoy.rs` (`http`) | — |
| Не HTTP | **есть**: `400 Bad Request` Go `net/http`: на конце первой строки, конце соединения или по истечении времени на запрос; затем `close_notify` и FIN, на TLS 1.3 и 1.2 | `decoy.rs` (`read_head`) | — |
| `Alt-Svc: h3=":443"` | **нет**: Caddy по умолчанию шлёт его, но HTTP/3 на этом порту нет; так отвечает Caddy с `protocols h1 h2` | `decoy.rs` | — |
| Ожидание следующего запроса | **иначе**: не дольше `listener.first_request` (60 с) от приёма соединения; Caddy держит простаивающее соединение 5 мин | `decoy.rs` (`within`) | редко нужно |
| Голова длиннее 64 КиБ | **иначе**: `431` на 64 КиБ, у Go — на 1 МиБ | `decoy.rs` (`TOO_LARGE`) | редко нужно |
| HTTP/2 (ALPN `h2`) | **иначе**: ответ `200` с `server`, `content-length`, `date` по своему h2; Go шлёт свой SETTINGS сразу после рукопожатия, мы — только когда протокол уже отказал (раньше нельзя: настоящему клиенту это сломало бы поток); в SETTINGS нет `HEADER_TABLE_SIZE`, на кривой preface — GOAWAY, а Go молча закрывает; HPACK — своё кодирование | `decoy.rs` (`h2`), `libs/h2` | редко нужно |
| Порог решения | **есть**: Trojan и AnyTLS — первое чтение (как sing-box), VLESS — первый байт версии или UUID, которого нет у пользователей; данные до решения уже прочитаны и достаются ответу | `modules/protocols/{trojan,vless,anytls}/src/inbound.rs` | — |
| Неверный пароль у своего клиента | **иначе**: клиент Trojan с чужим паролем получает `400` как данные назначения, как за `fallbacks` на веб-сервер; подсказка «closed before any reply» осталась только для UDP | `modules/system/dispatch/src/lib.rs` (`server_hint`) | — |
| Поток транспорта, в котором отказал протокол | **есть**: закрывается штатно для транспорта: WebSocket close, END_STREAM | `Conn::refuse` | — |
| Байты не TLS, присланные на вход с TLS | **иначе**: соединение закрывается на рукопожатии, и за транспортом (`ws`, `grpc`, `http`, `httpupgrade`) тоже; sing-box с транспортом держит его открытым, не отвечая. Не отвечает ни тот, ни другой | `modules/system/tls/src/server.rs`; `tests/e2e/scenarios/trojan/check.sh` (только ours) | — |
| Без TLS (`vless`, `anytls` на голом TCP) | **иначе**: тот же HTTP-ответ и FIN; sing-box шлёт RST | `decoy.rs` | — |

## Запрос, на который отвечает сервер Shadowsocks 2022

Ответ 2022 называет свой запрос по его salt. sing-shadowsocks отвергает ответ, только если этот salt
больше отправленного (`bytes.Compare(...) > 0`), поэтому записанный ответ на другой запрос может пройти;
ours принимает только тот salt, который отправил, как велит SIP022
(`modules/protocols/shadowsocks/src/stream.rs`). С правильным сервером разницы нет.

## Запрос Shadowsocks, который не открывается

sing-shadowsocks читает заголовок запроса 2022 одним `Read`: корректный запрос, разбитый на
TCP-сегменты, отвергается, а любой мусор сбрасывается сразу. Ours читает заголовок целиком, как бы
он ни был разбит, и поэтому должен дождаться остатка короткого заголовка; запрос, который не
открывается (мусор, повторённая соль, заголовок неизвестного пользователя), тогда тоже не
сбрасывается, а читается и отбрасывается, пока пир не закроет соединение или не истечёт
`listener.first_request.timeout`, и закрывается FIN, как молчащий клиент. Иначе по числу байт, на
котором сервер реагирует, зонд его опознал бы. То же верно для старых методов AEAD. Код —
`modules/protocols/shadowsocks/src/inbound.rs` (`serve`), проверка —
`garbage_of_any_length_is_closed_at_the_deadline` в
`modules/protocols/shadowsocks/tests/loopback.rs`.

## По протоколам

| Протокол | Что | Статус | Где | Оценка |
|---|---|---|---|---|
| `http` вход | `set_system_proxy` | **нет** | `crates/proto/src/http/inbound.rs` | платформа: на роутере не нужно |
| `http`, `mixed` вход | `domain_resolver` | **нет** | там же | не доделано |
| `http`, `mixed` вход | пересылаемый запрос с `Transfer-Encoding` рядом с `Content-Length` или по HTTP/1.0 | **иначе**: пересылается как у эталона (только `chunked`, длина отбрасывается; в HTTP/1.0 кодирований нет), но после ответа соединение клиента закрывается, как требует RFC 9112 (раздел 6.1); эталон его оставляет | `crates/proto/src/http/head.rs` (`keep_alive`) | — |
| `http`, `mixed` вход | пересылаемый запрос, который блокирует правило | **иначе**: соединение закрывается без ответа, как любое заблокированное; эталон отвечает `502` при любом методе reject. На недоступное назначение оба отвечают `502` | `crates/proto/src/http/server.rs` (`forward`) | — |
| `http`, `mixed` вход | ответ `101`, которого не просили | **иначе**: `502`; эталон закрывает соединение | там же | — |
| `http`, `mixed` вход | отказ (`400`, `407`) на запрос с телом | **иначе**: ответ сразу, затем пропускается до 256 КиБ тела, с ожиданием не дольше 5 с между частями и 60 с всего; тело `chunked` и тело за `Expect: 100-continue` закрывают соединение; эталон сначала читает тело, `chunked` тоже | там же (`refuse`) | — |
| `mixed` вход | SOCKS поверх TLS | **нет**: ``SOCKS over TLS on a mixed inbound is not supported`` (в эталоне работает) | `modules/protocols/mixed/src/lib.rs` | не доделано: SOCKS-сторона обслуживает только голый TCP |
| `socks` вход | `domain_resolver` | **нет** | `crates/proto/src/socks/inbound.rs` | не доделано: вместе с `http` |
| `socks`, `mixed` вход | имя пользователя SOCKS4 без `users` | **иначе**: эталон берёт его пользователем для `auth_user`; у нас непроверенное имя не учитывается, и клиент не выбирает себе маршрут и метку метрик | `crates/proto/src/socks/inbound.rs` | — |
| `http` вход и выход | HTTP/2, HTTP/3, UDP через CONNECT-UDP | **нет**: только HTTP/1.1 `CONNECT` | `crates/proto/src/http/inbound.rs`, `modules/protocols/http/src/outbound.rs` | не доделано (sing-box 1.15): там выход по умолчанию HTTP/2 с откатом на 1.1 |
| `socks` выход | UDP через SOCKS4 | **нет** (протокол не умеет) | `modules/protocols/socks/src/outbound.rs` | — |
| `socks` выход, `version: 4a` | имя назначения с NUL внутри | **иначе**: отказ; эталон пишет его как есть, и прокси принимает остаток имени за данные | `crates/proto/src/socks/socks4.rs` | — |
| `shadowsocks` вход | `managed` (SSM API) | **нет**: ``managed: not implemented yet`` | `modules/protocols/shadowsocks/src/inbound.rs` | редко нужно: нужен сервис `ssm-api` |
| `shadowsocks` вход | `destinations` (relay) | **нет**: ``destinations: relay is not implemented yet`` | там же | редко нужно |
| `shadowsocks` вход и выход | `method: aes-192-gcm` | **нет**: ``unsupported method: aes-192-gcm``; в `ring` нет AES-192, а ради метода, который никто не выбирает вместо `aes-128-gcm`/`aes-256-gcm`, пришлось бы держать второй, более медленный AES-GCM | `modules/protocols/shadowsocks/src/method.rs` | — |
| `trojan`, `vless` вход | `fallbacks` (Xray), `fallback`/`fallback_for_alpn` (sing-box, trojan) | **иначе**: одни правила Xray (`name`, `alpn`, `path`, `xver`) у обоих входов, в YAML — `fallbacks`; соединение идёт через маршрутизацию, как в sing-box (Xray набирает `dest` сам), поэтому `dest` — только `host:port` или порт, unix-сокетов и `serve-ws-none` нет; ALPN без своего правила идёт к правилу без `alpn` (sing-box у trojan закрывает соединение) | `crates/proto/src/fallback.rs`, `modules/protocols/{trojan,vless}/src/inbound.rs` | — |
| `vless` вход/выход | Vision поверх транспорта без VLESS Encryption | **нет** (как в Xray) | `modules/protocols/vless/src/inbound.rs`, `outbound.rs` | — |
| `vless` | `packetaddr` с доменным назначением | **нет** (как в эталоне) | `modules/protocols/vless/src/packet.rs`, `outbound.rs` | — |
| `vless` выход | `encryption.cipher` кроме `aes-256-gcm`/`chacha20-poly1305` | **нет** | `modules/protocols/vless/src/outbound.rs` | — |
| `anytls` выход | `dial.tcp.fast_open` | **нет** (как в эталоне) | `modules/protocols/anytls/src/outbound.rs` | — |
| Вход `mux` (sing-mux) и `anytls` | потоков, открытых одновременно в одной сессии | **иначе**: не больше 1024; сверх этого поток yamux сбрасывается, h2mux сообщает предел в SETTINGS (`MAX_CONCURRENT_STREAMS`), поток anytls закрывается FIN; у эталона предела нет, поэтому клиент с `max_connections: 1`, держащий больше 1024 потоков, получает отказ на следующие | `modules/protocols/mux/src/lib.rs` (`MAX_STREAMS`), `modules/protocols/anytls/src/session.rs` (`MAX_STREAMS`) | — (один клиент не должен заставлять сервер держать потоки без предела) |
| `hysteria2` вход и выход | `realm` (и сервис realm) | **нет** | `modules/protocols/hysteria2/src/inbound.rs`, `outbound.rs` | редко нужно |
| `hysteria2` вход | адрес, в хосте которого скобка, пробел или управляющий символ | **иначе**: TCP-запрос отклоняется, UDP-сообщение отбрасывается; эталон берёт такое имя и не может его разрешить либо передаёт следующему прокси | `libs/wire/src/addr/text.rs` (`split`) | — |
| `hysteria2` выход | рукопожатие как у Chrome (`ChromeParrot`): датаграммы после рукопожатия | **иначе**: первый пакет 1-RTT у нас — проба PMTUD quinn (~1350 байт), у эталона — короткий ACK; Initial и Handshake совпадают | `crates/quic/src/chrome.rs`, форк quinn | редко нужно |
| `hysteria2` вход и выход | `bbr_profile`: учёт потерь при разгоне, агрегация ACK, защита от переоценки | **нет**: у BBR quinn этих ручек нет; усиления и длина разгона — как в эталоне | `libs/quinn-ext/src/congestion.rs` | — |
| `hysteria2` вход | `masquerade: {type: file}`: несколько диапазонов `Range`, `If-None-Match`/`If-Match`/`If-Range`, типы из `/etc/mime.types` | **нет**: несколько диапазонов — весь файл, тип — встроенная таблица Go и сигнатуры | `modules/protocols/hysteria2/src/masquerade.rs` | — |
| `hysteria2` вход | HTTP/3 сервера: SETTINGS, `date` и `content-length` в ответах маскировки — как у quic-go | **иначе**: кодирование QPACK — своё, не quic-go: зонд, читающий его, отличит сервер. Транспортные параметры — как у quic-go, см. [QUIC](#quic) | `libs/quinn-ext/src/h3.rs`, `modules/protocols/hysteria2/src/masquerade.rs` | — |
| `hysteria2` вход | `masquerade: {type: proxy}` по HTTP/2 к `https`-сайту | **нет**: всегда HTTP/1.1 | `modules/protocols/hysteria2/src/masquerade.rs` | — |
| `shadowtls` вход | v1/v2 с TLS 1.3 у handshake-сервера | **нет** (как в эталоне) | `modules/protocols/shadowtls/src/inbound.rs` | — |
| `direct` выход | `override_address`, `override_port` | **нет** (удалены и в эталоне) | `crates/config/src/options/direct.rs` | мусор: есть `do: options` |
| `direct` | `detour` в «direct-контексте» (DNS, NTP) | **нет** (как в эталоне) | `modules/protocols/direct/src/lib.rs` | — |
| `tun` вход | `stack: gvisor`, `mixed` | **иначе**: стек всегда системный; ICMP echo отвечается на месте, а не уходит по правилам | `modules/protocols/tun/src/stack.rs` | — |
| `tun` вход | пакетное чтение (`BatchRead`), vnet-заголовок и offload (TSO, TCP/UDP GRO) | **нет**: пакет на `read`/`write`, устройство без `IFF_VNET_HDR`, таблица TCP (`TcpNat`) под одним мьютексом на все шарды; см. [ограничения](../../usage/protocols/tun.md#ограничения-производительности) | `modules/protocols/tun/src/stack.rs` (`run`), `nat.rs`, `lib.rs` (`FLAGS`) | не доделано: `ours_wireguard::offload` уже умеет vnet-заголовок |
| `tun` вход | `route_address_set`, `route_exclude_address_set` | **нет**: ``not implemented yet`` — нужно извлечение `ip_cidr` из rule-set'ов `router` и обновление по ним | `modules/protocols/tun/src/settings.rs` | не доделано |
| `tun` вход | `netns` | **нет**: ``not implemented yet`` | там же | не доделано: вместе с `netns` у слушателей |
| `tun` вход | предварительное сопоставление `auto_redirect` через nfqueue (`auto_redirect_nfqueue`, `auto_redirect_reset_mark`) | **нет**: поля принимаются, отказ правилом — после рукопожатия | `modules/protocols/tun/src/redirect.rs` | редко нужно |
| `tun` вход | `dns_mode: native` (DNS интерфейса в systemd-resolved) | **нет**: принимается с предупреждением; перехват `hijack` есть | `modules/protocols/tun/src/lib.rs` | редко нужно: на роутере resolved нет |
| `tun` вход | правила Docker при `auto_redirect` | **нет**; правила fw4 OpenWrt есть | `modules/protocols/tun/src/redirect.rs` | редко нужно |
| `tun` вход | поля Android (`include_package`, `exclude_package`, `include_android_user`), `platform` | **нет**: ошибка ``is for Android only`` (эталон на Linux их не применяет) | `modules/protocols/tun/src/config.rs` | — |
| `tun` вход | `udp_timeout` | **иначе**: `listener.udp.timeout`, как у остальных входов | там же | — |
| `wireguard` endpoint | `system: false` (стек gVisor) | **иначе**: всегда TUN и стек ядра, как `system: true`; `system` читается и не влияет | `modules/protocols/wireguard/src/lib.rs` | — |
| `wireguard` endpoint | `mode: kernel\|userspace\|auto` | **сверх эталона**: `kernel` — модуль `wireguard`/`amneziawg` через generic netlink, перехват соединений пиров через nftables `tproxy`; `auto` — kernel, если модуль есть и конфигурация ему по силам | `modules/protocols/wireguard/src/kernel.rs` | — |
| `wireguard` endpoint | `awg`, `ciphers` | **сверх эталона**: `awg` — AmneziaWG 3.1 (подмножества — 1.x и 2.0) в userspace и через модуль `amneziawg`; `persistent_keepalive_interval` пира принимает диапазон `N-M`; `ciphers` — шифры транспорта (ChaCha20-Poly1305, AES-GCM-128/256), согласование как в расширении AES-GCM для AmneziaWG (janeblower/amneziawg-go), только userspace | `modules/protocols/wireguard/src/options.rs`, `src/awg.rs`, `libs/wireguard/src/ciphers.rs` | — |
| `wireguard` endpoint | `awg.i1`–`i5` длиннее 65507 байт | **иначе**: ошибка конфигурации; amneziawg-go берёт любую длину, модуль ядра — до 65535, и ни тот, ни другой такую датаграмму не отправит | `libs/wireguard/src/awg.rs` | — |
| `wireguard` endpoint | `config_file` | **сверх эталона**: файл `wg`/`awg` (`[Interface]`, `[Peer]`, ключи AWG и `Ciphers`) — источник всего, что он выражает; совпадающие поля endpoint'а не действуют, с предупреждением; `PostUp` и т.п. пропускаются с предупреждением; у пира `name` (`# Name =`) | `modules/protocols/wireguard/src/conf.rs` | — |
| `wireguard` endpoint | `listen: auto\|all\|<интерфейс>\|<адрес>` | **сверх эталона**; **по умолчанию `auto`** — только адреса WAN (маршруты по умолчанию, оба семейства, следит за сменой), в sing-box — все адреса; без маршрута по умолчанию — все адреса с предупреждением. Ограничение — таблица nftables `inet ours-wg-listen-<интерфейс>`, сокет слушает все адреса | `modules/protocols/wireguard/src/listen.rs` | — |
| `wireguard` endpoint | `public_endpoint`, `name` пира | **сверх эталона**: адрес, который выдаётся клиентам (`auto` — WAN), и имя пира для людей; на работу не влияют | `modules/protocols/wireguard/src/options.rs` | — |
| `wireguard` endpoint | маршруты к `allowed_ips` пиров | **сверх эталона**: добавляются в `main` с метрикой `0x7fff0000` (ниже любых системных) — ответы через туннель проходят loose `rp_filter` | `modules/protocols/wireguard/src/tun.rs` | — |
| `wireguard` endpoint | приём соединений пиров | **иначе**: в userspace — переписывание на слушатель endpoint'а в самом процессе (как system-стек sing-tun), ICMP к чужим адресам отбрасывается; в kernel — nftables `tproxy`, обращения к адресам хоста идут прямо к хосту | `modules/protocols/wireguard/src/nat.rs`, `kernel.rs` | — |
| `wireguard` endpoint | `workers`, `on_demand` | **нет**: читаются и не влияют | `modules/protocols/wireguard/src/lib.rs` | — |
| `wireguard` endpoint | `detour` (блок `dial`) | **иначе**: только userspace (в `auto` — с сообщением); сокет endpoint'а слушает loopback, у каждого пира с адресом — свой loopback-сокет, который пересылает датаграммы через пакетное соединение выхода; пир без адреса достижим, только если сам пришёл через выход | `modules/protocols/wireguard/src/detour.rs` | — |

## QUIC

Hysteria, TUIC, Hysteria2, DNS поверх QUIC и HTTP/3 и XHTTP поверх HTTP/3 у нас работают на
quinn, в sing-box и Xray — на quic-go. На проводе они выглядят как quic-go v0.61 из
sing-box 1.14.4 (`crates/quic/src/go.rs`, `TransportConfig::quic_go` форка quinn):

- hello клиента — hello `crypto/tls` Go 1.26 поверх QUIC, байт в байт кроме случайных частей
  (`ours_tls13::quic::GO`); ChromeParrot клиента Hysteria2 оставляет hello Chrome
  (`disable_chrome_parrot` переключает на Go);
- транспортные параметры — в порядке quic-go, первым его зарезервированный параметр, его
  `max_ack_delay`, `max_udp_payload_size`, `active_connection_id_limit` и размер датаграмм, и
  окна, с которых начинает quic-go: 2 и 3 МиБ (TUIC, DNS, XHTTP), сразу все 8 и 20 МиБ у
  Hysteria и Hysteria2, окно из опций `quic` — сразу целиком;
- идентификаторы соединения клиента пустые, первый идентификатор назначения — 8–20 случайных
  байт, у сервера — 4 байта;
- датаграммы рукопожатия по 1280 байт, дополнение в пакете Initial после ACK, имя сервера в
  ClientHello разрезано пополам и вторая половина уходит последней, номера пакетов в два байта
  с 0, ACK пакетов Initial и Handshake без задержки; сервер отдаёт первые идентификаторы
  соединения вместе с пакетами Handshake, обе стороны подтверждают первый пакет 1-RTT сразу.

`crates/quic/tests/quic_go.rs` сверяет первые полёты обеих сторон с полётами выхода и входа
tuic sing-box, снятыми с loopback.

| Что | У нас | Вердикт |
|---|---|---|
| ServerHello сервера | **иначе**: rustls ставит `key_share` перед `supported_versions`, Go — после | — (порядок в rustls не настраивается; так же во всех TLS-входах) |
| Пределы потоков в транспортных параметрах | **иначе**: эталон разрешает серверу 2^60 потоков (TUIC — обоих видов, Hysteria и Hysteria2 — двунаправленных) и клиенту TUIC — однонаправленных; у нас 1024 | — quinn держит состояние каждого потока, который может открыть собеседник |
| TUIC с `zero_rtt_handshake`; заданы `tls.cipher_suites` или `tls.curve_preferences` | **иначе**: hello rustls — он умеет ранние данные и показывает эти опции | — |
| Сервер просит HelloRetryRequest'ом SecP256r1MLKEM768, SecP384r1MLKEM1024 или P-521, которые hello Go предлагает без ключа | **нет**: рукопожатие не состоится | редко нужно: серверы берут один из присланных ключей |

## Блоки протоколов

Какие блоки принимает протокол, объявляет его модуль (`Provide::Blocks` в
`modules/protocols/*/src/lib.rs`). Сравнение с эталоном:

| Блок | У нас | В sing-box | Оценка |
|---|---|---|---|
| `mux` у входа и выхода | `vless`, `trojan`, `shadowsocks` | плюс `vmess` | не доделано: вместе с vmess |
| `transport` | `vless`, `trojan` | плюс `vmess` | не доделано: вместе с vmess |
| `tls` у `shadowsocks`/`socks` | нет | нет | — |

## Сверх эталона

Вход `mtproto`: прокси Telegram MTProto с секретом `ee`, см.
[mtproto](../../usage/protocols/mtproto.md).
