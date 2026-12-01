[English](../../../architecture/modules/hysteria2.md) | Русский

# `hysteria2`

Hysteria2 (sing-box `protocol/hysteria2` над `sing-quic/hysteria2`): QUIC-соединение, которое
клиент аутентифицирует одним запросом HTTP/3; затем поток на TCP-соединение и QUIC-датаграммы
для UDP, со скоростью, о которой договорились стороны. Неаутентифицированным сервер отвечает как
обычный HTTP/3-сервер (masquerade).

| | |
|---|---|
| Крейт | `ours-mod-hysteria2`, `modules/protocols/hysteria2` |
| Features бинарника | `hysteria2-inbound`, `hysteria2-outbound` (`hysteria2` включает обе) (включает `tls` и `ours-mod-tls/quic`) |
| Features крейта | нет |

## `requires`

`dial`, `tls` — как у [`hysteria`](hysteria.md): сокет через `Dialer`, TLS QUIC из блока `tls`.

## `provides`

- `Provide::Blocks`: inbound — `tls`; outbound — `tls`, `dial`.
- `Provide::Inbound`/`Provide::Outbound { key: "hysteria2" }`, схемы `inbounds.hysteria2`,
  `outbounds.hysteria2`.

Синтаксис: [`hysteria2`](../../usage/protocols/hysteria2.md).

## Зависимости

`ours-quic` (эндпоинты, обфускация, `connect_early`/0-RTT, port hopping), `ours-quinn-ext`
(Salamander и Gecko, Brutal и профили BBR, HTTP/3), `ours-http` (клиент masquerade-прокси),
`ours-tls-options`, `ours-bufpool`, `ours-api`, `ours-codec`, `ours-json`,
`rand_core` + `getrandom`, `bytes`, `arc-swap`, `http`.

## Устройство

- `src/protocol.rs` — поля запроса аутентификации, запрос и ответ TCP-потока, UDP-сообщение.
- `src/udp.rs` — UDP поверх датаграмм: flow — сессия соединения, пакет — сообщение или его
  фрагменты.
- `src/outbound.rs` — по `ours_quic::CONNECTIONS_PER_THREAD` аутентифицированных соединений на
  поток рантайма; новый поток берёт то, где меньше открытых потоков (`ours_quic::Load`), flow —
  любое; при потере — новое; port hopping через `ours_quic::hopping`.
- `src/inbound.rs` — HTTP/3 для всех до аутентификации, прокси после; не-аутентификацию отдаёт
  masquerade в отдельной задаче.
- `src/masquerade.rs` — ответ строкой, файлы каталога (`http.FileServer` Go; файловые операции —
  в `spawn_blocking`) или обратный прокси (`httputil.ReverseProxy` с `Rewrite`) через
  `ours_http::Client` по HTTP/1.1 с прямым TCP.
- `src/options.rs` — опции, включая obfs (`salamander`, `gecko`), realm, masquerade
  (файл, прокси, строка), пользователи; разбор URL как `url.Parse` Go.
- `src/lib.rs` — транспорт QUIC: `bbr_profile` — `ours_quinn_ext::congestion::bbr`,
  `brutal_debug` — `SwitchFactory::debugged` с меткой `inbound/hysteria2[tag]` или
  `outbound/hysteria2[tag]`. `disable_chrome_parrot` принимается и ничего не меняет.

При сборке отклоняется (`… not implemented`) `realm`.

## Reload

Пользователи — `ArcSwap`, `hot_changed`; декодер `ours_config::listener_with_users` выносит
`users` из холодной формы блока, поэтому их смена не пересобирает inbound (как у
[`http`](http.md#reload)).

## Тесты

`modules/protocols/hysteria2/tests/hysteria2.rs` — TCP и UDP, Salamander и Gecko, согласованная
скорость, профили BBR с `brutal_debug`, неверный пароль, masquerade каталогом и прокси;
юнит-тесты в `protocol.rs`. E2E: `tests/e2e/scenarios/hysteria2`, `hysteria2-ext`.
