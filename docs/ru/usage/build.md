[English](../../usage/build.md) | Русский

# Своя сборка

Каждый протокол, транспорт и подсистема ours — отдельная функция сборки, а вход и выход протокола
собираются отдельно. [`build.toml`](../../../build.toml) в корне репозитория перечисляет их все,
всё включено. Выключите ненужное, и его код не попадёт в бинарник: роутеру, который подключается
к одному серверу VLESS, нужна лишь малая часть.

Машина для сборки не нужна: форк репозитория собирает бинарники релиза в GitHub Actions.

## Выбор функций

Снимите отметки с ненужного; файл ниже меняется следом и готов к копированию. Отметка ключа
отмечает то, что ему нужно, снятие снимает то, чему нужен он
([Что от чего зависит](#что-от-чего-зависит)); `build.py` тянет то же, что бы ни стояло в файле.

<div class="ours-picker" markdown></div>

```toml
--8<-- "build.toml"
```

Конфигурация, которая использует не вошедшее в сборку, не проходит `ours check` с
``... is not built in`` и списком того, что собрано. `ours version` печатает функции бинарника.

## Что от чего зависит

Включённому ключу нужны ключи его строки, а им — свои: `dns.udp` нужен `dns.enabled`, а тому —
`routing.router`. Ключу, которого нет в таблице, ничего не нужно. Выбор выше следует этой
таблице; `tests/test_build_config.py` сверяет её с функциями `app/ours/Cargo.toml`.

| Ключ | Что нужно |
|---|---|
| `protocols.anytls.inbound`, `protocols.anytls.outbound`, `protocols.hysteria.inbound`, `protocols.hysteria.outbound`, `protocols.hysteria2.inbound`, `protocols.hysteria2.outbound`, `protocols.shadowtls.inbound`, `protocols.shadowtls.outbound`, `protocols.trojan.inbound`, `protocols.trojan.outbound`, `protocols.tuic.inbound`, `protocols.tuic.outbound`, `tls.ktls` | `tls.enabled` |
| `protocols.shadowsocks.v2ray-plugin` | `tls.enabled`, `transports.ws`, `mux.xray` |
| `protocols.vless.mux-cool` | `protocols.vless.inbound` |
| `protocols.tproxy.auto-nft` | `protocols.tproxy.inbound`, `routing.router` |
| `protocols.wireguard.awg`, `protocols.wireguard.ciphers`, `app.clients` | `protocols.wireguard.endpoint` |
| `routing.group.probe` | `routing.group.enabled` |
| `routing.rules.metadata`, `routing.rules.ip`, `routing.rules.domain`, `routing.rules.dns`, `routing.rules.port`, `routing.rules.process`, `routing.rules.network`, `routing.rules.neighbor`, `routing.rule-sets.inline`, `routing.rule-sets.local`, `routing.rule-sets.remote`, `routing.rule-sets.binary`, `routing.rule-sets.dat`, `dns.enabled` | `routing.router` |
| `dns.udp`, `dns.tcp`, `dns.tls`, `dns.https`, `dns.quic`, `dns.h3`, `dns.local`, `dns.mdns`, `dns.hosts`, `dns.fakeip`, `app.adblock` | `dns.enabled` |
| `app.dashboard` | `app.api` |

## Сборка в форке

1. Сделайте форк [репозитория](https://github.com/janeblower/ours) на GitHub.
2. Откройте вкладку **Actions** форка и включите workflows: в новом форке GitHub их выключает.
3. Замените `build.toml` в форке своим и закоммитьте в ветку по умолчанию.
4. **Actions** → **Release** → **Run workflow**.
5. Когда запуск закончится, бинарники лежат в **Releases** форка.

| Файл | Для чего |
|---|---|
| `ours-x86_64-linux` | Серверы и ПК |
| `ours-x86_64-linux-upx` | То же, сжатое UPX, для маленьких дисков |
| `ours-aarch64-linux` | ARM-роутеры, Raspberry Pi, ARM-серверы |
| `ours-aarch64-linux-upx` | Роутеры с маленькой флеш-памятью |
| `SHA256SUMS` | Контрольные суммы файлов выше |

Бинарник UPX занимает около трети места на флеше, но при каждом запуске распаковывается в память:
берите его, когда не хватает именно флеша.

```sh
sha256sum -c --ignore-missing SHA256SUMS
install -m 755 ours-aarch64-linux /usr/bin/ours
ours version
```

## Сборка на своей машине

С инструментами из [Установки](install.md#что-нужно) `dist/build.py` превращает профиль в функции
Cargo и запускает сборку:

```sh
cp build.toml router.toml   # ненужное — false
python3 dist/build.py --config router.toml --target x86_64-unknown-linux-musl
python3 dist/build.py --config router.toml --print   # только список функций
```

Как ключи соответствуют функциям и что включает каждая: [Сборка бинарника](../architecture/build.md).
