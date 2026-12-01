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
  однопоточный: в многопоточном это ждёт RCU); `allowed_cpus`, `pin_current_thread` —
  привязка шардов к CPU.
- `tproxy` — сокеты прозрачного прокси (`IP_TRANSPARENT`): TCP-listener (исходный адрес
  назначения — локальный адрес принятого соединения), UDP с `IP_ORIGDSTADDR`, `reply_socket`
  — ответ с адреса исходного назначения; варианты `*_handed`/`inherited_*` для reload.
- `cmsg` — управляющие сообщения в байтах: чтение того, что заполнил `recvmsg` (длина за
  пределами заполненного или короче заголовка завершает обход), и запись одного для `sendmsg`.
- `udp` — пачки UDP (`recvmmsg`/`sendmmsg`, GSO/GRO): `MAX_BATCH`, `receive`, `send`,
  `poll_send_with_zerocopy`, `offloads_enabled`; одиночные `sendmsg`/`recvmsg` с GSO/GRO для WireGuard:
  `send_segments`, `receive_segments`, `segments_control`, `enable_gro`.
- `zerocopy` — `MSG_ZEROCOPY` для TCP/UDP: буферы держит сборщик завершений, а не отправляющая
  задача, пока ядро их не отпустит; общие UDP-сокеты делят одну последовательность ID через
  `SO_COOKIE`. Порог — `MIN_WRITE`. Уведомление о завершении поднимает EPOLLERR, а tokio хранит его
  как окончательное «закрыто на запись»: собственная готовность сокета после этого считает полный
  сокет готовым, и писатель крутится до исчерпания бюджета задачи. `Writable` ждёт записи по
  своей регистрации дубликата дескриптора и пересоздаёт её, когда до неё доходит уведомление;
  через него пишут релей (копия и splice) и пакетный UDP-отправитель. Насколько далеко идёт
  zerocopy — `Extent`, его задаёт `set_extent` из `runtime.zerocopy`: `Off`; `Basic` (по умолчанию) —
  целый буфер, прочитанный самим релеем, в голый TCP-сокет и пачки UDP; `All` — ещё диапазоны и
  куски релея и пачки записей своего TLS, не больше `ALL_IN_FLIGHT` (2) отправок в полёте на
  TCP-сокет (иначе 8). Каждая отправка в полёте держит буфер, который следующее чтение не возьмёт:
  на облачном стенде `All` с 8 не был быстрее `Basic` ни по Гбит/с, ни по CPU на ГБ и добавлял
  TLS-релею 10–16 МиБ, с 2 — 3–4 МиБ. `OURS_ZEROCOPY=0` и `OURS_ZEROCOPY=all` перекрывают
  конфигурацию; `OURS_ZEROCOPY=force` не выключает zerocopy на маршрутах, где ядро копирует (veth,
  loopback): между namespace копия достаётся CPU получателя, и стенд видит, что экономит
  отправитель.
- `splice` — TCP↔TCP через pipe: данные идут от сокета к сокету в ядре. Любая сторона может быть
  kTLS (трейт `KernelTls`): её не-data записи процесс разбирает сам. Pipe создаётся, только
  когда в направлении появились данные (простаивающее соединение не держит pipe), стартует с
  64 КиБ и растёт до 1 МиБ, как в Go, когда один вызов его заполнил.
- `netns` — системный вызов внутри сетевого namespace: `setns` меняет только поток, поэтому
  дозвон в namespace идёт на выделенном потоке, который заканчивается вместе с ним (поток из
  пула унёс бы namespace в чужую работу, включая `lookup_host` tokio).
- `watch` — слежение за файлом, как `fswatch` sing-box: следит за каталогом (замена файла
  переименованием видна), пачка записей считается одним изменением после паузы.

## Кто использует

`ours-api`, `ours-kernel`, `ours-relay` (splice), `ours-quic`, `ours-tls13` (kTLS-splice), бинарник
(`reserve_descriptors`, привязка CPU), модули `dial`, `dispatch`, `tls`, `dns`, `router` и
протоколы (`direct`, `socks`, `http`, `shadowsocks`, `trojan`, `vless`, `anytls`, `shadowtls`,
`hysteria2`, `tproxy`), `subscriptions` (watch).

## Особенности

- В `[lints]` — `workspace = true`, то есть `unsafe` запрещён. В `watch.rs` inotify-fd
  регистрируется устаревшим безопасным `AsyncFd::new` под `#[allow(deprecated)]`: замена
  `register` — `unsafe`.

## Тесты

Юнит-тесты в `src/`; `libs/net-sys/tests/` — `socket_options.rs`, `udp.rs`, `zerocopy.rs`
на реальных сокетах loopback.
