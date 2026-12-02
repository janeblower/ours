[English](../../../architecture/libs/ntp-wire.md) | Русский

# ours-ntp-wire

`libs/ntp-wire` — SNTP-пакет, и то, что обмен с сервером говорит о его часах.

## Устройство

Порт `common/ntp/message.go` из sing (RFC 5905):

- `NtpTime` — 64-битное время с фиксированной точкой, секунды с 1900 (`from_time`).
- `Message` — пакет: `request`, `encode`, `decode`, `stamp`; `Leap`.
- `Response::validate` — ответ пригоден, только если он свежий и близок к своим опорным часам;
  `answers(request, response)` — повторяет ли ответ время отправки запроса; `ClockError` — почему
  нет.
- `ClockOffset` (из [`ours-clock`](clock.md)) — смещение, вычисленное по четырём меткам.
- `exchange(response, sent, received)` — rtt и смещение по четырём меткам, как их считает
  `parseTime` в sing.
Сокет и дозвон — не здесь: их даёт модуль.

## Кто использует

`ours-mod-ntp` (`modules/system/ntp`), который реэкспортирует её как `ours_mod_ntp::Message` и т.п.

## Особенности

Зависит только от `ours-clock`.

## Тесты

Юнит-тесты в `src/lib.rs`; цель фаззинга `packet` в `fuzz/`; сценарий с сервером времени —
`modules/system/ntp/tests/instance.rs`.
