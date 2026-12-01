[English](../../../architecture/libs/ntp-wire.md) | Русский

# ours-ntp-wire

`libs/ntp-wire` — SNTP-пакет, и то, что обмен с сервером говорит о его часах.

## Устройство

Порт `common/ntp/message.go` из sing (RFC 5905):

- `NtpTime` — 64-битное время с фиксированной точкой, секунды с 1900 (`from_time`).
- `Message` — пакет: `request`, `encode`, `decode`, `stamp`, `transmit_time`; `Leap`.
- `Response::validate`/`answers` — ответ пригоден, только если он свежий и близок к своим
  опорным часам; `ClockError` — почему нет.
- `ClockOffset` (из [`ours-clock`](clock.md)) — смещение, вычисленное по четырём меткам.
- `exchange` — один обмен «запрос → ответ → смещение» над переданным сокетом.
Сокет и дозвон — не здесь: их даёт модуль.

## Кто использует

`ours-mod-ntp` (`modules/system/ntp`), который реэкспортирует её как `ours_mod_ntp::Message` и т.п.

## Особенности

Зависит только от `ours-clock`.

## Тесты

Юнит-тесты в `src/lib.rs`; сценарий с сервером времени —
`modules/system/ntp/tests/instance.rs`.
