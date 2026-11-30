[English](../../../architecture/libs/ntp-wire.md) | Русский

# ours-ntp-wire

`libs/ntp-wire` — SNTP-пакет, то, что обмен с сервером говорит о его часах, и время процесса
по нему.

## Устройство

Порт `common/ntp/message.go` из sing (RFC 5905):

- `NtpTime` — 64-битное время с фиксированной точкой, секунды с 1900 (`from_time`).
- `Message` — пакет: `request`, `encode`, `decode`, `stamp`, `transmit_time`; `Leap`.
- `Response::validate`/`answers` — ответ пригоден, только если он свежий и близок к своим
  опорным часам; `ClockError` — почему нет.
- `ClockOffset` — смещение и задержка, вычисленные по четырём меткам; `apply` — к времени.
- `exchange` — один обмен «запрос → ответ → смещение» над переданным сокетом.
- `clock` — время процесса (`now`, `unix_seconds`): системное со смещением, которое последним
  поставил сервис `ntp` (`set_offset`), как `ntp.TimeFuncFromContext` sing. Одно на процесс:
  конфигурация работает одна. Его читают проверка сертификатов (`ours-tls13`, `ours-mod-tls`),
  REALITY и Shadowsocks 2022; на 32-битном MIPS — через `ours-atomic64`.
Сокет и дозвон — не здесь: их даёт модуль.

## Кто использует

`ours-mod-ntp` (`modules/system/ntp`), который реэкспортирует её как `ours_mod_ntp::Message` и т.п.,
и ставит смещение `clock`; `ours-tls13`, `ours-mod-tls`, `ours-mod-shadowsocks` читают `clock`.

## Особенности

Зависит только от `ours-atomic64`.

## Тесты

Юнит-тесты в `src/lib.rs`, `src/clock.rs`; сценарий с сервером времени —
`modules/system/ntp/tests/instance.rs`, время процесса от него — `tests/clock.rs` там же.
