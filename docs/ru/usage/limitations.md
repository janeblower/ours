[English](../../usage/limitations.md) | Русский

# Ограничения и отличия

Чего в ours нет или что работает иначе, чем в sing-box и Xray. Здесь — то, что заметно при
переходе и выборе; полный список по полям, с местом в коде, — в
[отличиях для разработчиков](../architecture/differences/README.md).

## Платформа

- Только Linux. Сборок под macOS, Windows, BSD, Android и iOS нет и не будет: путь данных
  построен на `splice`, netlink, TPROXY и nftables. Графических клиентов нет.
- Проверяются x86_64 (тесты и сквозные сценарии) и aarch64 (сборка и запуск); прочие
  архитектуры не проверяются ([Платформы](install.md#платформы)).
- Готовые бинари есть только для x86_64 и aarch64, остальное собирается из исходников
  ([Установка](install.md)). `cargo install` с crates.io не работает: QUIC собирается из
  форка quinn.

## Конфигурация

- Свой формат YAML. JSON sing-box не принимается и не конвертируется; как перенести —
  [Переход с sing-box](migration.md).
- `selector` и `urltest` — это [группы](config/groups.md) с `rank`; `block` — действие маршрута
  `to: block`, а не выход.
- До версии 1.0 формат может меняться в минорных релизах; изменения и что писать вместо прежнего —
  в [CHANGELOG](../../../CHANGELOG.md).

## Протоколы

Нет:

- VMess (вход, выход и в подписках: такие серверы пропускаются с причиной в `ours check --fetch`);
- NaiveProxy, SSH, Tor;
- endpoint'ов Tailscale, OpenConnect, OpenVPN (WireGuard есть);
- транспорта V2Ray QUIC и mKCP;
- у входа `shadowsocks` — `managed` (SSM API) и `destinations`;
- `realm` у Hysteria 2.

Иначе или частично:

- HTTP-прокси (вход и выход) — только HTTP/1.1 `CONNECT`, без HTTP/2, HTTP/3 и CONNECT-UDP.
- SOCKS поверх TLS на входе `mixed` не принимается.
- XHTTP по HTTP/3 и `download` — только у VLESS.
- Входы `trojan`, `vless`, `anytls` без `fallbacks` отвечают чужому клиенту как веб-сервер Caddy,
  а не закрывают соединение ([TLS](blocks/tls.md#встроенный-ответ-чужому-клиенту)).

## TLS

- Нет ECH, ACME (выпуск сертификатов) и `certificate_providers`: сертификат входа — файлом.
- uTLS-отпечатки — только TLS 1.3 браузеров; отпечатков `360` и `android` (TLS 1.2) нет.
- REALITY и uTLS не применяются к QUIC (Hysteria, TUIC, DNS over QUIC) — как в sing-box.
- Версии TLS ниже 1.2 не поддерживаются.
- kTLS нестабилен и есть только в отдельной сборке ([TLS](blocks/tls.md#ktls-нестабильно)).

## Прочее

- Нет `experimental.clash_api` и `v2ray_api`: вместо них свой [Admin API](dashboard.md)
  (`/api/v1/`, схема OpenAPI) и метрики Prometheus.
- Нет `services` sing-box (`ssm-api`, `resolved`, `derp` и другие).
- У входа `tun` нет `route_address_set`, `route_exclude_address_set`, `netns`; `dns_mode: native`
  принимается с предупреждением. `tun` тратит больше CPU на байт, чем sing-tun: пакеты идут по
  одному, без offload; где скорость упирается в процессор, лучше `tproxy` или `auto_redirect`
  ([tun](protocols/tun.md#ограничения-производительности)).
- Нет `merge` нескольких файлов конфигурации: конфигурация — один файл.

## Смена сети

- ours не следит за сменой сети (адреса, маршрута, интерфейса). Соединения DNS по TCP/DoT,
  оставшиеся от прежней сети, распознаются по молчанию: первый запрос после смены ждёт до 3 с
  и уходит на новое соединение, а соединения старше 60 с не переиспользуются.

## Журнал и метрики

- Время в журнале — UTC, местный часовой пояс не поддерживается ([log](config/log.md)).
- Не у всех строк журнала есть id соединения: строки `inbound connection from` у `trojan`,
  `anytls` и `shadowtls` печатаются до разбора протокола (у `vless` и `shadowsocks` их нет),
  ошибки до маршрутизации тоже без id.
- Метрики Prometheus отдаёт тот же слушатель, что Admin API (`admin.listen`), отдельного адреса
  только для метрик нет. Нет метрик смены выбора и неудачных проб групп `urltest`, времени
  рукопожатия и состояния DNS-серверов ([дашборд](dashboard.md)).

## Производительность

[Сравнение](../index.md#сравнение) с sing-box и Xray верно только для его условий: одно ядро на прокси, две облачные машины, iperf3, указанные там
версии. Методика и как повторить замер на своём железе — в
[Замерах](../architecture/testing/benchmarks.md).
