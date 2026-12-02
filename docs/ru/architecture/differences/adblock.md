[English](../../../architecture/differences/adblock.md) | Русский

# Adblock и AdGuard Home

Модуль [`adblock`](../modules/adblock.md) повторяет фильтрацию AdGuard Home (urlfilter), но не
всю. Колонки — как в [README](README.md).

| Что | Статус | Где | Оценка |
|---|---|---|---|
| Модификаторы `$ctag`, `$denyallow` | нет: правило пропускается с предупреждением | `modules/dns/adblock/src/rules.rs` (`adguard`) | не доделано (`$denyallow`); `$ctag` — мусор без тегов клиентов |
| `$dnsrewrite` с типами кроме A, AAAA, CNAME (MX, TXT, HTTPS, SRV, PTR) | нет: правило пропускается | `rules.rs` (`dns_rewrite`) | не доделано |
| `$dnsrewrite` с CNAME | частично: отвечает записью CNAME без разрешения цели | `engine.rs` (`rewritten`) | не доделано |
| hosts-строка с непустым адресом | иначе: отвечает только на A/AAAA своего семейства; запросы другого семейства идут к upstream'у | `rules.rs` (`hosts`) | не доделано |
| Безопасный поиск, родительский контроль, Safe Browsing, блокировка сервисов | нет | — | мусор: не задача прокси-ядра |
| DNS-перезаписи из UI (Rewrites) | иначе: правила `$dnsrewrite` в `adblock.rules` | — | — |
| Клиенты по ClientID (DoH-путь, DoT SNI), MAC | нет: только адрес/сеть, inbound, пользователь | `engine.rs` (`profile`) | не доделано |
| Списки по клиентам | иначе: подмножество чёрных списков (`clients.<имя>.lists`); белые и свои правила — всегда | `engine.rs` | — |
| Проверка ответа (CNAME, IP) | иначе: только записи ответа — цели CNAME и адреса A/AAAA; HTTPS/SVCB-подсказки не проверяются | `engine.rs` (`answer_targets`) | не доделано |
| Фильтрация собственных запросов прокси | иначе: не фильтруются (только клиентские через `exchange`) | `modules/dns/dns/src/router.rs` | — (дизайн) |
| Ответ на блокировку | частично: `null_ip`, `nxdomain`, `refused`, свои адреса; NXDOMAIN/NODATA без SOA | `engine.rs` (`blocked`) | не доделано: SOA |
| Статистика | иначе: топы по суткам (до 1000 ключей в сутки), а не по часам | `stats.rs` | — |
| Журнал запросов | иначе: кольцо в памяти + JSON lines порциями, без поиска по файлу и без ответа целиком | `querylog.rs` | — |
| Обновление списков | иначе: без ETag/If-Modified-Since; одинаковое содержимое не перекомпилируется | `runtime.rs` (`fetch`) | не доделано: ETag |
| `$badfilter` для hosts-строк | иначе: `\|x^$badfilter` отключает и `0.0.0.0 x` (в AdGuard Home hosts-строки не отключаются) | `rules.rs` | — |
| Списки из `.srs` | сверх эталона: домены, суффиксы (`.x` как `\|\|x^`), правила AdGuard и regex из rule-set'а sing-box | `rules.rs` (`srs`) | — |
| Блокировка соединений по домену | сверх эталона: `enforce_on_route` после правил маршрута | `runtime.rs` (`Veto`) | — |
| Выключение/пауза | иначе: пауза и остановка через Admin API без записи в конфиг; `enabled` — через черновик | `api.rs` | — |
