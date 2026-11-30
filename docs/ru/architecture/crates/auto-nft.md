[English](../../../architecture/crates/auto-nft.md) | Русский

# ours-auto-nft

`crates/auto-nft` — `auto_nft` inbound'а tproxy: таблица, отправляющая в tproxy то, что
процесс должен видеть, policy routing, доставляющий это в локальный сокет, и удаление записей
conntrack, ставших неактуальными после смены набора перехвата.

## Устройство

- Всё пишется по netlink через [`ours-net-info`](../libs/net-info.md): батчи nf_tables
  (`ours_net_info::nft`), правила и маршруты rtnetlink (`ours_net_info::policy`), ctnetlink
  (`ours_net_info::conntrack`). Программы `nft`, `ip`, `conntrack` не запускаются.
- `table.rs` — таблица `inet ours` (`TABLE`): решение принимается на первом пакете
  потока и хранится в `ct mark`; каждый следующий пакет перехваченного потока берёт первое
  правило `prerouting`, любой другой возвращается на втором. Первый пакет ищется один раз в
  `@capture4`/`@capture6` — элементы `source . destination . protocol . port` (диапазоны).
  `Plan` — марки (`own_mark`, `router_mark`) и параметры; `Element` — элемент множества.
- `AutoNft::apply(plan, elements, forget_flows)` — первый вызов или вызов с другим планом
  заменяет таблицу целиком и пишет маршрутизацию; иначе меняются только множества перехвата.
  С `forget_flows` забываются потоки, которые шли мимо процесса, а теперь перехватываются.
  `remove` — удалить таблицу и маршрутизацию; `is_applied`.
- `clean(plan)` — удалить таблицу (кто бы её ни записал) и маршрутизацию: то, что осталось
  после упавшего процесса.

## Кто использует

Только бинарник: `app/ours/src/auto_nft.rs` (фича `auto-nft`, тянет `tproxy` и
`router`); без фичи — `app/ours/src/auto_nft_disabled.rs`.

## Почему не модуль

Таблица — свойство процесса, а не одной конфигурации: бинарник пишет набор перехвата, который
просят правила работающей конфигурации, при старте, после reload и после обновления rule-set, и
снимает его при выходе, в том числе по ошибке после старта (`app/ours/src/auto_nft.rs`);
`clean` убирает остатки после сбоя — по команде `ours clean` и при старте `run` (`clean_left`:
только если таблица `inet ours` на месте — таблица маршрутизации 100 бывает и у хоста), если в
сетевом пространстве имён нет другого процесса ours (`app/ours/src/leftovers.rs`: каждый `run` держит
абстрактный Unix-сокет `ours/run/<pid>`, который ядро закрывает при любой смерти процесса, а
`/proc/net/unix` показывает только сокеты своего пространства имён). Для набора нужны опции tproxy (`ours-mod-tproxy`) и правила роутера (`ours_mod_router::bypass`)
— поэтому бинарник, а не модуль.

## Тесты

`crates/auto-nft/tests/netns.rs` — таблица, как её держит ядро (`nft list table`), против
эталона в `crates/auto-nft/tests/data/`. Тесты меняют netfilter, поэтому идут только в собственном network
namespace и с `OURS_NETNS_TESTS=1`:

```sh
cargo test -p ours-auto-nft --test netns --no-run
unshare -rn sh -c 'ip link set lo up && OURS_NETNS_TESTS=1 "$1" --ignored --test-threads 1' sh /path/to/test-binary
```

Подставьте путь к исполняемому файлу из вывода Cargo. Для тестов TUN используйте
`-p ours-mod-tun` на первом шаге, затем запустите полученный бинарь в отдельном netns.

Сквозной сценарий без root — `tests/e2e/netns/auto-nft.sh`, см. [E2E](../testing/e2e.md).
