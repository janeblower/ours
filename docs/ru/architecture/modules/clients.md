[English](../../../architecture/modules/clients.md) | Русский

# `clients`

Что выдаётся клиентам хоста: новый пир WireGuard (ключи, адрес туннеля, запись пира) и его
конфигурация в форматах клиентов; ссылки и подписка для пользователей inbound'ов `vless`,
`hysteria2`, `tuic`. Работает поверх загруженной конфигурации, с экземпляром не живёт: его
вызывают Admin API (`/api/v1/clients…`) и `ours client` ([CLI](../../usage/cli.md#ours-client)).

| | |
|---|---|
| Крейт | `ours-mod-clients`, `modules/config/clients` |
| Feature бинарника | `clients` (в `default`, включает `wireguard`) |
| Features крейта | нет |

## `requires`

`wireguard`: опции endpoint'а (`WireGuardEndpointOptions`, уже слитые с `config_file`), разбор
и запись файла `wg`/`awg` (`conf`).

## `provides`

Ничего: модуль — функции над `Config`, которые берёт бинарник (`app/ours/src/clients.rs`).

## Зависимости

`ours-mod-wireguard`, `ours-wireguard` (ключи: `keys::generate` — как `wg genkey`,
`keys::random` — PSK), `ours-net-info` (`wan` — адрес для `auto`), `ours-native-config`
(`runtime` — вид inbound'ов; `fragment`/`replace` — правка YAML), `x25519-dalek` (публичный
ключ REALITY из приватного), `base64`, `qrcodegen` (QR, без зависимостей).

## Устройство

- `src/lib.rs` — `list`, `add`, `remove`, `export`; ответ — `Reply { value, change, warnings }`,
  `Change::File` (новый текст `config_file`) или `Change::Source` (новый YAML). `persist`
  пишет через временный файл в том же каталоге и `rename`, сохраняя права. `check_writable`:
  файл открывается на дозапись, в каталоге создаётся пробный файл; иначе добавление и удаление
  клиентов — ошибка «not writable … disabled».
- Где хранится пир. С `config_file` — секция `[Peer]` дописывается в конец файла
  (`conf::append_peer`, остальной текст побайтно), удаление снимает только её секцию. Без него
  — в YAML, тем же механизмом, что правка в дашборде: `peers` endpoint'а дописывается как блочный
  список (`fragment` + `replace` из `native-config`, комментарии вне `peers` целы); Admin API
  применяет новый YAML и сохраняет его в файл, если запущенная конфигурация была сохранена
  (иначе предупреждение: несохранённые правки дашборда без спроса не пишутся), `ours client`
  пишет его в файл `-c`. Отдельного файла состояния нет: пир — обычная часть конфигурации.
- Приватный ключ клиента есть только в ответе `add`; в файле и YAML — публичный ключ и PSK.
  `export` существующего пира пишет вместо ключа заглушку.
- `src/wg.rs` — адрес: в каждой подсети endpoint'а (по одной на семейство, `/31`, `/32`,
  `/127`, `/128` пропускаются) наименьший адрес хоста, не сетевой и не широковещательный, не
  адрес endpoint'а и не внутри `allowed_ips` пира не шире подсети (пир с `0.0.0.0/0` адрес не
  занимает); поиск ограничен 2^20 адресами. `public_endpoint`: `host:port`, `host` (порт —
  `listen_port`), `auto`/пусто — адрес WAN, публичный раньше частного, IPv4 раньше IPv6;
  частный или CGNAT — предупреждение. Форматы: `wg` (`wg-quick`), `awg` (`awg-quick`, с
  параметрами `awg` и `Ciphers` endpoint'а), `qr` (SVG `.conf`), `sing-box` (элемент
  `endpoints` 1.11+), `xray` (элемент `outbounds`). `wg`, `sing-box`, `xray` недоступны, если у
  endpoint'а AmneziaWG или в `ciphers` нет `chacha20-poly1305`; причина — в `unavailable`.
- `src/links.rs` — по виду inbound'а из `ours_native_config::runtime`: `vless://uuid@host:port?…`
  (`security` `reality` с `pbk` из приватного ключа, `sid`, `fp=chrome`; `tls` с `sni`, `alpn`;
  `type` `tcp`/`ws`/`httpupgrade`/`grpc`/`http`/`xhttp` с `path`, `host`, `serviceName`, `mode`;
  `flow`), `hysteria2://password@host:port/?sni&obfs&obfs-password`,
  `tuic://uuid:password@host:port?congestion_control&udp_relay_mode&sni&alpn`; имя — фрагмент
  `#user`. Хост: из запроса, иначе `tls.server_name` (кроме REALITY), иначе адрес WAN.
  Подписка — ссылки построчно в base64 (как отдаёт и читает v2rayN). VLESS Encryption ссылкой
  не выдаётся (строку клиента из `decryption` сервера не получить).
- `src/qr.rs` — SVG одним `path`, рамка 4 модуля, уровень коррекции L (длинные конфигурации AWG
  с I1–I5 иначе не помещаются).

## Тесты

`src/tests.rs`: золотые файлы форматов (`tests/golden`, `OURS_BLESS=1` перезаписывает),
`awg`-файл читается обратно `conf::parse`; добавление в YAML (следующий адрес, комментарии
целы, ключ не сохраняется, удаление, endpoint без `peers`); добавление в `config_file` и
удаление (текст дописан, временных файлов нет, файл только для чтения — ошибка); ссылки —
золотой файл и разбор подписки модулем `subscriptions` (поля сервера сходятся); экспорт
существующего пира без ключа; список. `src/wg.rs`: выделение адресов, `public_endpoint`.
JSON для sing-box и Xray из золотых файлов проверен `sing-box check` 1.14.4 и
`xray run -test` 26.11.9 вручную.
