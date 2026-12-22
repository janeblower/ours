[English](../../../architecture/testing/e2e.md) | Русский

# E2E: `tests/e2e`

Сквозные сценарии в Docker: настоящий клиент, прокси в роли tproxy-шлюза и цель — по
отдельным контейнерам. Один и тот же сценарий прогоняется на нашем бинарнике и на эталоне.

## Стенд (`tests/e2e/compose.yaml`)

```
client 10.200.1.10 ──lan── proxy 10.200.1.254 / 10.200.2.254 ──wan── target 10.200.2.10
                                                                        (сервисы на 203.0.113.10)
```

- Маршрут по умолчанию клиента — прокси, у прокси `net.ipv4.ip_forward=0`: всё, что дошло до
  цели, прошло через проверяемую реализацию.
- Сервисы цели (`bin/target.sh`) живут на 203.0.113.10, о котором Docker не знает: HTTP на
  `tcp/8080` (`ok`, 8 МиБ случайных данных и их sha256, rule-set), UDP-эхо `udp/9000`, iperf3,
  удерживаемые соединения и т.д.
- `bin/gateway.sh` в контейнере прокси пишет правила nftables tproxy на порт 7895, policy
  routing и запускает реализацию: `sing-box run -c` с `sing-box.json` или
  `ours run -c` с `ours.yaml` сценария.
- Образы — `tests/e2e/Dockerfile`: Alpine с инструментами (`curl`, `socat`, `iperf3`, `nft`, `openssl`,
  `python3`), цель `sing-box` — бинарь из официального образа v1.14.4 по digest, `xray` —
  релиз по sha256, `ours` — бинарь монтируется с хоста.
- `PROXY_CPUS`, `PEER_CPUS` — cpuset прокси и пиров.

## Запуск

```sh
PROXY=ours     tests/e2e/run.sh [--verbose] [сценарий...]
PROXY=sing-box tests/e2e/run.sh [--verbose] [сценарий...]
```

- Без сценариев — все из `tests/e2e/scenarios/`.
- `PROXY` — `ours` (по умолчанию), `sing-box` (эталон) или `xray`. Для `xray` `gateway.sh` ждёт
  `xray.json` в сценарии; он есть только у `vless-fallback`.
- С `PROXY=ours` скрипт собирает `cargo build -p ours --target
  x86_64-unknown-linux-musl` (как для OpenWrt; бинарь работает на Alpine; нужен `musl-gcc`)
  и берёт его из `CARGO_TARGET_DIR`, а без неё — из `target/` чекаута. Если каталог сборки
  общий, переменную нужно экспортировать, иначе в контейнер попадёт не тот бинарь. `OURS_BIN` —
  готовый musl-бинарь (например, замороженный baseline), сборка тогда не идёт.
- Скрипт сам входит в [runner](runner.md) и грузит модули ядра `nft_tproxy nf_tproxy_ipv4
  nf_tproxy_ipv6 nft_fib_inet` (контейнеры делят ядро хоста); `sudo modprobe` зовётся только
  для тех, что ещё не загружены.
- Прогоны `ours` и `sing-box` — **последовательно**: compose-проекты
  (`ours-e2e-<сценарий>-<PROXY>`) используют одни и те же подсети.

## Сценарий

`tests/e2e/scenarios/<имя>/`:

- `check.sh` — проверки, выполняется `run.sh` через `.` после подъёма стенда;
- `ours.yaml` — наша конфигурация, `sing-box.json` — та же для эталона (обе обязательны);
- сопутствующие файлы (`ca.pem`, `server.pem`, `server.key`, `binary.srs`, `dhcp.leases`,
  альтернативные конфигурации для reload) копируются в `/run/proxy`.

Помощники `run.sh`:

- `on <сервис> <команда…>` — выполнить в контейнере;
- `expect <имя> <ожидание> <сервис> <команда…>` — вывод команды ровно равен ожиданию;
- `expect_udp_start <имя>` — восемь новых UDP-потоков получают обратно очередь из восьми
  датаграмм целиком; только для ours, эталон пропускается (см. [отличия](../differences/protocols.md));
- `expect_log <имя> <сервис> <текст>` — в логе сервиса есть строка с текстом (так
  доказывается, что трафик пошёл через протокол, а не `direct`).

Помощники в контейнерах — `tests/e2e/bin/`: `dns.py`, `probe.py` (TLS-рукопожатие),
`socks5udp.py` (UDP ASSOCIATE), `hold.py` (удержание соединений), `udp_batch.py`,
`udp_options.py`, `udp_pressure.py`, `ours-reload.sh` (reload нашей реализации на другую
конфигурацию сценария). Ветвление по `$PROXY` внутри `check.sh` — только для того, что
реализации делают разными средствами (reload, `selector`, `tls-fragment`, `udp-options`).

## Правило эталона

Проверка, которая падает и на эталоне (`PROXY=sing-box`), неверна. Сначала исправляется
сценарий (или проверка убирается), только потом ищется ошибка в нашем коде. Намеренные
отличия от sing-box проверяются отдельно и описываются в [differences](../differences/README.md).

## Без Docker: `tests/e2e/netns/auto-nft.sh`

`auto_nft` сквозь: client → router (наш, tproxy с `auto_nft`) → target, каждый в своём
network namespace своего user namespace — netfilter и маршрутизация хоста не трогаются. Нужны
`nft`, `ip`, `curl`, `socat`, `python3` и те же модули ядра. Цель отвечает адресом источника,
по нему видно, прошёл поток через ядро, через процесс (`via-wan`) или через `direct`.
`OURS_BIN` — готовый бинарь, иначе `cargo build -p ours`. В конце — что остаётся после SIGKILL:
старт без `auto_nft` и `ours clean` убирают таблицу и правила, `clean` отказывается при живом
процессе, ошибка после записи таблицы (занятый адрес `--dashboard`) её снимает.

## Без Docker: `tests/e2e/netns/tun.sh`

Вход `tun` так же, без root: client → router (`tun` с `auto_route`, затем с `auto_redirect`;
затем вход `redirect` за правилом nftables) → target, IPv4 и IPv6. Проверяются TCP и UDP
клиента и самого роутера, перехват DNS к адресу устройства и (с `auto_redirect`) к любому
серверу, reload с изменённым входом (только ours), удаление правил и таблицы при остановке,
остатки после SIGKILL и их удаление стартом и `ours clean` (только ours: sing-box после SIGKILL
тоже оставляет свою таблицу и правила).
`PROXY=sing-box SING_BOX_BIN=<sing-box 1.14>` — тот же сценарий на эталоне; бинарь берётся,
например, из образа `sbrs-e2e/sing-box`, который собирает `PROXY=sing-box tests/e2e/run.sh` (`docker cp`).

## Без Docker: `tests/e2e/netns/leftovers.sh` и `tests/e2e/host.sh`

`leftovers.sh`, без root, как скрипты выше: вход `tproxy` отбрасывает поток на свой же слушатель
(в том числе при `ip_nonlocal_bind` и с AnyIP-маршрутом) и пропускает чужой адрес на том же
порту; `ours clean` не трогает чужие правила на приоритетах `tun`; то, что после SIGKILL остаётся
от `auto_nft` (и при следующем старте с другой меткой) и от интерфейса WireGuard в режиме ядра,
снимается, а интерфейс WireGuard, созданный не ours, не перехватывается и не удаляется;
`dist/install.sh` с локальным релизом оставляет старый бинарь, если новый отвергает конфигурацию;
`dist/openwrt/ours.init` на заглушке procd передаёт службе и `ours clean` переменные из файла env.
Для части WireGuard нужен модуль `wireguard`.

`host.sh` нужен настоящий root одноразового хоста (`sudo OURS_BIN=… tests/e2e/host.sh`): сохранение
из дашборда оставляет владельца и права файла; перевод системных часов не сдвигает время
экземпляра, у которого `ntp` измерил смещение (часы хоста переводятся на год вперёд и обратно);
`dist/systemd/ours.service` с ограничениями запускает `auto_nft` в своём сетевом пространстве имён,
а его `ExecStopPost` снимает оставленное после SIGKILL.
