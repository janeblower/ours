[English](../../../architecture/libs/sys.md) | Русский

# ours-sys

`libs/sys` — крейт workspace с `unsafe`: системные вызовы, которых нет ни в `rustix`, ни в `socket2`.
У него свои `[lints]` без `forbid` (см. [`unsafe`](README.md#unsafe)). `unsafe` — только
сами вызовы; то, что записало ядро (адреса, управляющие сообщения, значения опций), читает
безопасный код над байтами.

- `setsockopt(fd, level, name, &[u8])`, `getsockopt(fd, level, name, &mut [u8])` — опции по номеру,
  значение в тех байтах, что берёт ядро: `TCP_FASTOPEN[_CONNECT]`, `IP_BIND_ADDRESS_NO_PORT`,
  `SO_RCVLOWAT`, `IP[V6]_RECVORIGDSTADDR`, `IP_PKTINFO`, `IPV6_RECVPKTINFO`, `UDP_GRO`,
  `SO_ZEROCOPY`, `TCP_BRUTAL_PARAMS`.
- `recvmsg(fd, buf, &mut Control<N>, flags)` — одна датаграмма с управляющими сообщениями;
  `Message` — длина, источник, заполненная часть буфера управления и флаги (`MSG_TRUNC`,
  `MSG_CTRUNC`).
- `recvmmsg(fd, bufs, controls, out, flags)` — до `MAX_BATCH` (64) датаграмм. Заголовки, адреса
  источников и iovec — на стеке и собираются заново при каждом вызове, поэтому короткий адрес или
  длина управления одного вызова не переходят в следующий; ничего не аллоцируется.
- `Control<N>` — буфер управляющих сообщений с выравниванием `cmsghdr` (ядро пишет заголовки на
  месте); вызывающий хранит его и переиспользует.
- `socket_addr(bytes)` — `sockaddr_in`/`sockaddr_in6` из байт (источник, `IP[V6]_ORIGDSTADDR`).
- `thread_cpu_time(tid)` — `clock_gettime` по CPU-часам чужого потока, как их строит
  `pthread_getcpuclockid` glibc (`/proc/<tid>/schedstat` нет в ядрах без `CONFIG_SCHED_INFO`, в том
  числе в WSL).

- `cmsg` — управляющие сообщения в байтах, безопасным кодом: чтение того, что заполнил `recvmsg`
  (длина за пределами заполненного или короче заголовка завершает обход), и запись одного для `sendmsg`.

Отправка с управляющим сообщением — безопасный `sendmsg` из `socket2`.
