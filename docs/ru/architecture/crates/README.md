[English](../../../architecture/crates/README.md) | Русский

# Вспомогательные крейты `crates/`

Крейты, которые не являются ни модулем (`modules/*/*`, `ours-mod-*`, описывают себя константой
`MODULE`), ни библиотекой `libs/` (та не может зависеть ни от чего в workspace вне `libs/`).
Сюда попадает общий код, которому нужен контракт `ours-api`, но который сам
ничего в ядро не регистрирует: его вызывают модули или бинарник. Исключение — `ours-auto-nft`:
контракт ему не нужен, его использует только бинарник.

`crates/api` (контракт) и `crates/kernel` (ядро) описаны отдельно — см.
[Контракт](../contract/README.md) и [Ядро](../kernel/README.md). Правила зависимостей — в
[Слоях](../layers.md).

| Крейт | Пакет | Назначение | Зависит от модулей (обычные зависимости) |
|---|---|---|---|
| config | `ours-config` | разбор конфигурации: значения узлов, общие блоки, помощники схемы, значения по умолчанию, типы опций и трейты фабрик (`dial`, `mux`, `cache`); его читают крейты из `CONFIG_READERS` (правило П-6 в [Слоях](../layers.md)) | нет |
| runtime | `ours-runtime` | рантайм хоста и сокетов: прослушивание, раскладка шардов, бюджет окон QUIC, системный `Host` (`SystemHost`) | нет |
| http-config | `ours-http-config` | опции HTTP-клиента | нет |
| [native-config](native-config.md) | `ours-native-config` | загрузчик нативного YAML, правка текста, JSON Schema | нет |
| [testkit](testkit.md) | `ours-testkit` | загрузка конфигурации и свободный порт для тестов | нет |
| [dns-types](dns-types.md) | `ours-dns-types` | типы секции `dns` и интерфейс DNS-правил | нет |
| [relay](relay.md) | `ours-relay` | перекачка данных между сторонами, UDP NAT | нет |
| route-api | `ours-route-api` | обход правил и условия модулей в правиле в записанном виде | нет |
| [tracker](tracker.md) | `ours-tracker` | таблица живых соединений, диагностика | нет |
| [uot](uot.md) | `ours-uot` | UDP-over-TCP v1/v2 | нет |
| [http](http.md) | `ours-http` | HTTP-клиент для rule-sets, DoH, проб, подписок, туннелей | нет |
| [quic](quic.md) | `ours-quic` | QUIC-эндпоинты hysteria/hysteria2/tuic | нет |
| [transport-api](transport-api.md) | `ours-transport-api` | контракт транспорта: клиентский и серверный трейты, `Setup`, варианты блока `transport`, `V2Ray*Options`; протоколы и модули транспортов берут его вместо модуля `transport` | нет |
| proto | `ours-proto` | общее для протокольных модулей: fallback, HTTP- и SOCKS-серверы, рукопожатия HTTP/1 и HTTP/2, decoy; см. ниже | нет |
| tls-options | `ours-tls-options` | опции TLS, разбор блока `tls` и `Tls` — фабрика клиентов и серверов TLS, которую публикует модуль `tls` | нет |
| [auto-nft](auto-nft.md) | `ours-auto-nft` | таблица nftables и policy routing для `auto_nft` | нет |

`ours-proto` разбит на features, по одной на каждую общую часть:

- `fallback` — fallback: `trojan`, `vless`, `mtproto`;
- `http-server`, `socks-server` — HTTP- и SOCKS-серверы: `http`, `socks`, `mixed`;
- `http1` — ограниченный разбор HTTP/1-рукопожатия: `transport-ws`, `transport-httpupgrade`,
  `transport-xhttp`; его `Prefixed` сохраняет splice и kTLS после рукопожатия;
- `h2` — HTTP/2-туннель HTTP-транспортов: `transport-http`, `transport-grpc`,
  `transport-xhttp`;
- `decoy` — ответ на чужое соединение: `trojan`, `vless`, `anytls`, `mtproto`;
- `cool` — кадры mux.cool с `Destination`: `mux` (клиент Xray), `vless` (XUDP), `shadowsocks`
  (`v2ray-plugin`);
- `users` — списки пользователей у входов с пользователями.

Плюс `app/ui` — Admin API и дашборд: [ui](ui.md). Он не в `crates/`, а в `app/`, потому что
зависит от `ours-kernel`, а это разрешено только крейтам `app/`.

## Почему не модуль и не библиотека

- **Не модуль**: крейт не предоставляет ни типа inbound/outbound, ни секции, ни точки
  расширения; его код нужен нескольким модулям сразу (`ours-relay` — `direct`,
  `shadowsocks`, `tproxy`, `tun`, `wireguard`, `dispatch`, `ours-proto`; `ours-proto` — `http`, `socks` и `mixed`; `ours-quic` — трём
  QUIC-протоколам). Будь он модулем,
  потребовались бы `requires` и сервисы ради обычного вызова функции.
- **Не библиотека**: нужен `ours-api` (`Stream`, `Metadata`, `Outbound`, опции); то, что он берёт у
  модуля, приходит через контракт (`ours-http` строит TLS-клиенты, а `ours-proto` берёт TLS-серверы через
  `ours_api::tls`,
  `ours-quic` дозванивается через `ours_api::udp`).
  `tests/layers.py` запрещает библиотекам зависеть от чего-либо вне `libs/`.

Зависимость модуля от крейта, который сам зависит от модуля, прямо в `requires` не попадает;
тест бинарника `a_module_requires_the_modules_its_crate_depends_on` проверяет только прямые
зависимости крейта модуля от крейтов других модулей (см. [how-to: модуль в
бинарник](../how-to/module.md)).
