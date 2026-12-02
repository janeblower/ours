[English](../../../architecture/libs/net-sys.md) | Русский

# ours-net-sys

`libs/net-sys` — сокеты Linux сверх того, что tokio открывает сам. Каждый сокет создаётся через
`socket2` и `rustix`, которые держат системные вызовы за безопасными интерфейсами (недостающее —
через [`ours-sys`](sys.md)), и
затем отдаётся tokio.

## Модули

- `lib.rs` — `SocketOptions` (интерфейс, mark, keep-alive, опции UDP: `apply_udp`,
  `apply_keep_alive`, `local_address`), `Family`; `widen_receive_buffer` — буфер приёма сверх
  `rmem_max`, где процессу можно (сокеты QUIC); `OwnMark` (поле `own_mark`) — mark, который
  несёт каждый сокет экземпляра, чтобы цепочка output `auto_nft` пропускала собственный трафик
  прокси (и `auto_redirect` входа `tun`); `original_destination` — `SO_ORIGINAL_DST` (входы
  `redirect` и `tun`); передача слушающих сокетов при reload (`inherited_tcp_listener`,
  `inherited_udp_socket`: дубликат делит сокет, очередь accept и флаги, оба владельца
  просыпаются, пока старый не отпустит); `reserve_descriptors` (рост таблицы fd, пока процесс
  однопоточный: в многопоточном это ждёт RCU); `allowed_cpus`,
  `set_thread_affinity`, `current_thread_id` — привязка шардов к CPU; `thread_cpu_time` (через
  `ours-sys`) — CPU-время потока.
- `tproxy` — сокеты прозрачного прокси (`IP_TRANSPARENT`): TCP-listener (исходный адрес
  назначения — локальный адрес принятого соединения), UDP с `IP_ORIGDSTADDR`, `reply_socket`
  — ответ с адреса исходного назначения; варианты `*_handed`/`inherited_*` для reload.
- `cmsg` — управляющие сообщения в байтах: чтение того, что заполнил `recvmsg` (длина за
  пределами заполненного или короче заголовка завершает обход), и запись одного для `sendmsg`.
- `udp` — пачки UDP (`recvmmsg`/`sendmmsg`, GSO/GRO): `MAX_BATCH`, `receive`, `send`,
  `poll_send_with_zerocopy`, `offloads_enabled`; одиночные `sendmsg`/`recvmsg` с GSO/GRO для WireGuard:
  `send_segments`, `receive_segments`, `segments_control`, `enable_gro`.
- `zerocopy` — `MSG_ZEROCOPY` для TCP/UDP:
    - Как работает: буферы держит сборщик завершений, а не отправляющая задача, пока ядро их не
      отпустит. Общие UDP-сокеты делят одну последовательность ID через `SO_COOKIE`. Записи
      короче `MIN_WRITE` копируются.
    - `Writable`: уведомление о завершении поднимает EPOLLERR, а tokio хранит его как
      окончательное «закрыто на запись». После этого собственная готовность сокета считает
      полный сокет готовым, и писатель крутится, пока не кончится бюджет задачи. `Writable` ждёт
      записи по своей регистрации дубликата дескриптора и пересоздаёт её, когда до неё доходит
      уведомление. Через него пишут релей (копия и splice) и пакетный UDP-отправитель.
    - `Extent`, его задаёт `set_extent` из `runtime.zerocopy`: `Off`; `Basic` (по умолчанию) —
      целый буфер, прочитанный самим релеем, в голый TCP-сокет и пачки UDP; `All` — ещё диапазоны
      и куски релея и пачки записей своего TLS. Каждая отправка в полёте держит буфер, поэтому
      `All` разрешает на TCP-сокете не больше `ALL_IN_FLIGHT` (2) (иначе 8): больше не прибавляло
      скорости и стоило памяти. `OURS_ZEROCOPY=0` и `OURS_ZEROCOPY=all` перекрывают
      конфигурацию. `OURS_ZEROCOPY=force` оставляет zerocopy там, где ядро всё равно копирует
      (veth, loopback), — для замеров между namespace.
- `splice` — TCP↔TCP через pipe: данные идут от сокета к сокету в ядре. Любая сторона может быть
  kTLS (трейт `KernelTls`): её не-data записи процесс разбирает сам. Pipe создаётся, только
  когда в направлении появились данные (простаивающее соединение не держит pipe), стартует с
  64 КиБ и растёт до 1 МиБ, как в Go, когда один вызов его заполнил.
- `netns` — системный вызов внутри сетевого namespace: `setns` меняет только поток, поэтому
  дозвон в namespace идёт на выделенном потоке, который заканчивается вместе с ним (поток из
  пула унёс бы namespace в чужую работу, включая `lookup_host` tokio).
- `watch` — слежение за файлом, как `fswatch` sing-box: следит за каталогом (замена файла
  переименованием видна), пачка записей считается одним изменением после паузы.
- `stream` — формы буфера, в которых конец потока может сейчас отдать или принять данные; по ним
  релей выбирает путь для пары.
- `batch` — пачки UDP, общие для `direct`, NAT TPROXY и транспортов с UDP в кадрах.
- `retry` — задержка повтора, общая для циклов TCP accept и приёма UDP.

## Кто использует

`ours-api`, `ours-config`, `ours-runtime`, `ours-kernel`, `ours-relay` (splice), `ours-proto`,
`ours-quic`, `ours-tls13` (kTLS-splice), бинарник (`reserve_descriptors`, привязка CPU), модули
`dial`, `dispatch`, `tls`, `dns`, `adblock`, `router`, `subscriptions` (watch) и большинство
протоколов (`direct`, `tproxy`, `redirect`, `tun`, `wireguard`, `shadowsocks`, `trojan`, `vless`,
`anytls`, `shadowtls`, `mux`, `mtproto` и другие).

## Особенности

- В `[lints]` — `workspace = true`, то есть `unsafe` запрещён. Системные вызовы идут через
  безопасные обёртки `rustix` и `socket2`, а немногие недостающие — через `ours-sys`;
  управляющие сообщения читаются и пишутся безопасным кодом над байтами.
- Где новый API требует `unsafe`, оставлен старый безопасный: `watch.rs` и `zerocopy.rs`
  регистрируют дескриптор устаревшим `AsyncFd::new`/`with_interest` под `#[allow(deprecated)]`,
  потому что замена — `unsafe`.

## Тесты

Юнит-тесты в `src/`; `libs/net-sys/tests/` — `batch.rs`, `socket_options.rs`, `udp.rs`, `zerocopy.rs`
на реальных сокетах loopback.
