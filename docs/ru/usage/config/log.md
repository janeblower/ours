[English](../../../usage/config/log.md) | Русский

# `log` — журнал

```yaml
log:
  level: info
  output: /var/log/ours.log
  timestamp: true
```

| Поле | Смысл | По умолчанию |
|---|---|---|
| `level` | `trace`, `debug`, `info`, `warn`, `error` | `info` |
| `output` | `stderr`, `stdout` или путь к файлу (дописывается) | `stderr` |
| `format` | `text` или `json` (один объект на строку) | `text` |
| `timestamp` | Печатать время (UTC) в каждой строке | `true`; в stderr под systemd (`JOURNAL_STREAM`) — `false`: время ставит журнал |
| `disabled` | Выключить журнал | `false` |

- `warning` — то же, что `warn`; `fatal` и `panic` — то же, что `error`.
- Текстовый журнал в терминале цветной. JSON выводится без цветовых кодов.
- Секция применяется при перезагрузке конфигурации. Уровень, формат и вывод можно сменить без перезапуска процесса.
- Неизвестный уровень или формат — ошибка `check`, запуска или перезагрузки.

При `format: json` у каждого события есть поля `level` и `fields`, а при включённых метках
времени — `timestamp`. Адреса, номер соединения и другие подробности могут входить в
`fields.message`:

```json
{"level":"INFO","fields":{"message":"[12] rejected by rule[3]"}}
```

Для службы под systemd оставьте `output: stderr` и настройте срок хранения в journald.
Для файла настройте внешнюю ротацию. После переименования отправьте `SIGUSR1`, чтобы
переоткрыть журнал по действующему пути. Например, в `postrotate` для logrotate вызовите
`systemctl kill --kill-who=main --signal=SIGUSR1 ours`. При ошибке открытия ours продолжит
писать в прежний файл.

`FATAL …` о неудачном запуске печатаются в stderr независимо от секции.

Что пишется в журнал:

- Первая строка — сборка: `ours 0.1.0 (<коммит>, <дата>, <target>) starting`; при остановке по
  сигналу — `ours stopping (SIGTERM)` и `ours stopped`. Журнал без этих строк оборвался иначе.
- Строки одного соединения начинаются с его номера: `[12] inbound/trojan[in]: [alice] inbound
  connection from … to …` (имя пользователя — в той же строке), `[12] outbound/…`,
  `[12] rejected by rule[3]` — отклонено правилом с этим номером в `route.rules`.
- Соединение, которое вход закрыл до маршрутизации (неудачное рукопожатие TLS, неверный пароль,
  сканер, посетитель сайта-прикрытия REALITY), пишется на `debug`; на `info` — первое за минуту
  на вход, с числом остальных: `… process connection from …: … (41 more refused since the last
  such line; debug logs each)`. Счётчик — `ours_inbound_refused_total` ([метрики](../dashboard.md#метрики)).
- Паника (ошибка в ours) пишется строкой `ERROR panic in thread … at <файл>:<строка>: …` с
  версией и коммитом — в настроенный `output`, а если он не stderr, то и в stderr. Паника в
  соединении закрывает только его; любая другая останавливает процесс так же, как `SIGTERM`
  (перехват `auto_nft` снимается), с кодом выхода 1 и backtrace в журнале. Backtrace паники
  соединения — с `RUST_BACKTRACE=1`.

С включённым дашбордом (`--dashboard` или `admin.listen`) последние 256 записей журнала (не ниже
настроенного уровня) видны в разделе «События» — [Дашборд](../dashboard.md).
