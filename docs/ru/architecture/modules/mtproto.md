[English](../../../architecture/modules/mtproto.md) | Русский

# `mtproto`

Inbound MTProto-прокси для клиентов Telegram с секретом `ee`: фальшивое TLS-рукопожатие, подписанное
секретом, затем obfuscated2 внутри прикладных записей TLS. Inbound расшифровывает сторону клиента,
заново шифрует её для датацентра, который запросил клиент, и отдаёт маршрутизации TCP-соединение к
этому датацентру. Соединение, которое не подписал ни один секрет, уходит в fallback, и зондирующий
видит сайт, названный в секрете. Middle-прокси Telegram (а с ними и спонсорские каналы) не используются.

| | |
|---|---|
| Крейт | `ours-mod-mtproto`, `modules/protocols/mtproto` |
| Features бинарника | `mtproto` |
| Features крейта | нет |

## `requires`

Ничего: inbound только принимает соединения; соединение с датацентром идёт через маршрутизацию.

## `provides`

- `Provide::Inbound { key: "mtproto" }`, схема `inbounds.mtproto`.

Синтаксис: [`mtproto`](../../usage/protocols/mtproto.md).

## Зависимости

`ours-proto` (`decoy`, `fallback`, `users`), `ours-config`, `ours-clock`, `ours-api`, `ours-codec`,
`ours-net-sys`, `ours-bufpool`; `aes`, `ctr`, `hmac`, `sha2`.

## Устройство

- `src/lib.rs` — `MODULE` и декодер (`listener_members`, `fallbacks`, `hot_users`).
- `src/inbound.rs` — слушатель, рукопожатие, выбор между датацентром и fallback.
  Повторённый hello считается чужим и уходит в fallback.
- `src/faketls.rs` — фальшивый TLS: ClientHello, чей random — HMAC под секретом с вложенным
  временем, ServerHello с такой же подписью, записи, которые только обрамляют данные.
- `src/obfs.rs` — obfuscated2: 64-байтовый заголовок, AES-256-CTR на каждое направление, адреса
  датацентров.
- `src/relay.rs` — пересылка между клиентом и датацентром; оба шифра работают в буфере пересылки,
  без лишних копий.
- `src/options.rs` — `MtprotoInboundOptions`, `MtprotoUser`.

Время в hello сверяется с `ours_clock::Clock`.

## Reload

Пользователи перезагружаются на месте, как в [`http`](http.md#reload); `validate_hot` сначала проверяет новые секреты.

## Ограничения

Без `fallbacks` на адресе не из loopback inbound пишет предупреждение: TLS-рукопожатие
зондирующего обрывается, а не получает ответ настоящего сайта.

## Тесты

Юнит-тесты в `src/inbound.rs`, `src/faketls.rs`, `src/obfs.rs`, `src/relay.rs`; фаззинг в `fuzz/`.
