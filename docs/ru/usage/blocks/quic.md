[English](../../../usage/blocks/quic.md) | Русский

# Блок `quic`

Протоколы поверх QUIC — [`hysteria`](../protocols/hysteria.md),
[`hysteria2`](../protocols/hysteria2.md), [`tuic`](../protocols/tuic.md) — принимают в блоке
протокола общий блок `quic`, одного вида у inbound и у outbound. Те же поля прямо в блоке
протокола — ошибка (`` `idle_timeout` is `quic.idle_timeout` ``). Пустое или нулевое поле
оставляет значение протокола по умолчанию.

| Поле | Тип | Значение |
|---|---|---|
| `idle_timeout` | длительность | Закрыть соединение после стольких секунд без трафика |
| `keep_alive_period` | длительность | Как часто слать keep-alive |
| `stream_receive_window` | размер (`8 MB`, `16777216`) | Окно приёма одного потока |
| `connection_receive_window` | размер | Окно приёма всего соединения |
| `max_concurrent_streams` | число | Сколько потоков может открыть собеседник |
| `initial_packet_size` | число | Начальный размер пакета (не меньше 1200) |
| `disable_path_mtu_discovery` | bool | Не искать MTU пути |

Значения по умолчанию у протоколов:

| | `idle_timeout` | `keep_alive_period` | Окно потока / соединения | Потоков у сервера |
|---|---|---|---|---|
| `hysteria`, `hysteria2` | 30s | 10s | 8 МиБ / 20 МиБ | 1024 |
| `tuic` | по умолчанию quinn | нет, вместо него `heartbeat` (10s) | 6 МиБ / 64 МиБ | 1024 |

TLS для QUIC обязателен и всегда 1.3. [REALITY](reality.md), uTLS-отпечатки, фрагментация
ClientHello и kTLS над QUIC не работают — загрузка завершается ошибкой.

## Пример

```yaml
outbounds:
  hy2:
    hysteria2:
      server: hy.example.com:443
      password: secret
      tls:
        sni: hy.example.com
      quic:
        idle_timeout: 60s
        keep_alive_period: 15s
        max_concurrent_streams: 256
route:
  final:
    outbound: hy2
```
