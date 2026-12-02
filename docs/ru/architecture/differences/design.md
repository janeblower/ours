[English](../../../architecture/differences/design.md) | Русский

# Сознательные отличия дизайна

Эти отличия сознательные: ours не стремится повторить здесь эталон.

| Что | У эталона | У нас | Почему |
|---|---|---|---|
| Формат конфигурации | sing-box JSON, Xray JSON | Только свой YAML; JSON не читается и не конвертируется | JSON принёс бы в загрузку и reload особенности Go-декодирования sing-box (ключи без учёта регистра, повторные ключи, `null`); ошибки YAML указывают строку и столбец |
| Сущности | Списки с `tag` | Карты «имя → описание»; `tag` — ошибка | Уникальность имён обеспечивает структура |
| Тип сущности | Поле `type` | Ключ блока протокола / вида (`vless:`, `transport: {ws:}`, `rank: {delay:}`) | Один способ записи; блоки, зависящие от протокола (`tls`, `transport`, `mux`), вложены в его блок |
| Адреса | `server` + `server_port`, `listen` + `listen_port` | Одна строка `host:port`; пара — ошибка | Короче, без рассинхронизации |
| Группы | Outbound'ы `selector`, `urltest`; Xray-балансировщики | Секция `groups` с `members` и `rank: manual\|order\|delay\|stable`, `pick`, `spread` | Одна модель вместо трёх; балансировка между несколькими лучшими |
| Отказ | Outbound `block`, действие `reject` | Только действие `to: block`; outbound `block` — ошибка (`crates/native-config/src/entity.rs`, `outbound`) | Одно правило — одно действие; `final: block` порождает скрытый outbound сам |
| Правило | `action` + поля в одном объекте, `type: logical`, `invert` | `match` + ровно одно из `do`/`to`; логика `any`/`all`/`not` (`modules/routing/router/src/syntax.rs`) | Видно, завершает ли правило маршрут |
| `route.final` | Имя outbound'а; иначе первый | Обязателен; принимает всё, что `to` | Нет неявного «первого outbound'а» |
| Rule-set'ы | `route.rule_set` | Секция `rule_sets`; `route.rule_set` — ошибка (`crates/native-config/src/rules.rs`, `route`) | Rule-set'ы нужны и `route`, и `dns` |
| DNS у outbound'а | `domain_resolver` у dial, `route.default_domain_resolver` | Ведущие правила `dns.rules` с `outbound: <имя>`/`"*"` (`modules/dns/dns/src/syntax.rs`, `resolver_prefix`) | Весь DNS в одной секции |
| DNS-серверы | `dns.servers` списком, `type: tls` | `dns.upstreams` картой, вид `dot`, `bootstrap` вместо `domain_resolver` у сервера | `tls` — блок настроек; цепочек bootstrap нет по построению |
| Fakeip | Сервер `fakeip`, действие `route` на него | Пул `dns.fakeip` и метка `do: fakeip`, ответ преобразуется после `to` (`modules/dns/dns/src/router.rs`, `label_fake_ip`) | Fakeip не достаётся внутренним запросам; NXDOMAIN/пустые ответы честные |
| Независимый кэш DNS | `independent_cache` опционален (устарел в 1.14) | Всегда раздельный по upstream'ам | Один upstream — один ответ |
| Повторы в YAML | — | Якоря, алиасы, merge keys, теги запрещены (`libs/yaml`); замена — `outbounds.defaults` | Повторы видны в дашборде и при правке |
| Подписки | Нет в sing-box (outbound providers только в форках) | Секция `subscriptions`; серверы — `<подписка>/<имя>`, ссылки на них только через группы | Состав меняется при обновлении |
| Перезагрузка | Пересоздаёт всё | Пересобирает только изменённое; политики `reload` у секции, входа, выхода, правила (`crates/api/src/dispatch.rs`, `Policies`) | Соединения не рвутся без нужды |
| Перехват | `tun` с `auto_route`/`auto_redirect` | `tun` как у эталона и, кроме того, `tproxy` + `auto_nft` с расчётом множества перехвата по правилам; `to: bypass` | С `auto_nft` трафик мимо прокси остаётся в ядре |
| Сборка | Build tags | Модули и features; тип вне сборки — ``is not built in (feature …)`` (`crates/kernel/src/modules.rs`) | Маленькие бинари под роутер |
| Управление | Clash API, V2Ray API | Свой Admin API и дашборд (`app/ui`) | Работа с YAML-текстом, preview/apply/rollback |
| Кэш-файл | bbolt-база | Каталог с журналами (`modules/system/cache/src/enabled.rs`) | Запись без блокировки пути данных |

Поддержка чужих форматов «на всякий случай» не добавляется.
