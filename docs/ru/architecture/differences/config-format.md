[English](../../../architecture/differences/config-format.md) | Русский

# Формат конфигурации

Расхождения в том, как читается запись, а не в функциях. Сознательные решения формата — в
[design.md](design.md).

## Принимается молча (надо отказывать или действовать)

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `route.override_android_vpn` | предупреждение | `crates/config/src/options/route.rs` | платформа; можно отказывать на Linux |
| `--disable-color` | ошибка (`unknown flag`) | `app/ours/src/main.rs` (`parse_args`) | мусор: цвет определяется по терминалу |

## Проверяется поздно

| Что | Статус | Где | Оценка |
|---|---|---|---|
| `default` группы `manual`, не входящий в `members` | Ошибка при сборке (``group `x`: default `y` is not a member``) с позицией группы (`ours_native_config::place`), не при загрузке | `modules/routing/group/src/lib.rs` (`Group::new`); `crates/native-config/src/entity.rs` (`chosen_by_default`) проверяет только существование имени | сделать: проверять в загрузчике с позицией |
| Пустая группа | ``group `x`: `members` is empty`` при сборке, с позицией группы | `modules/routing/group/src/lib.rs` (`tags`) | можно: ошибка загрузки |
| `block: reply` в `route` | Проходит загрузку; для каждого соединения — ошибка в журнале и закрытие без RST. Так же у эталона (`route/route.go`): `reply` осмыслен только для ICMP через TUN | `modules/system/dispatch/src/lib.rs` (`reject_stream`) | мусор: ICMP через наш `tun` отвечает стек, правила его не видят; можно отказывать при загрузке |

## Сообщения об ошибках

Часть сообщений говорит не в терминах YAML:

| Сообщение | Где возникает | Что не так |
|---|---|---|
| `parse rule[0]: …`, `parse dns rule[0]: …` | `modules/routing/router/src/lib.rs`, `dns.rs` | `check` и `run` печатают позицию правила и `rule: …` (`ours_native_config::place` по `Origin`); Admin API и перезагрузка — по-прежнему индекс |
| ``` `http_client` and `download_detour` name two ways to download ``` | `modules/routing/router/src/remote.rs` | У нас поле называется `via` |

## Командная строка

| Что | Статус | Где | Оценка |
|---|---|---|---|
| Несколько `-c` / `-C` | **иначе**: одна конфигурация — ``one configuration: give `-c` or `-C` once``; каталог `-C` с одним YAML; слияния нет | `app/ours/src/main.rs` (`parse_args`, `native_options`) | — (один файл — дизайн) |
| `merge` | **нет** | — | противоречит одному файлу |
| `format` | **иначе**: YAML не пересобирается — правятся только пробелы и пустые строки, комментарии и отступы остаются | `app/ours/src/format.rs` | — (у `libs/yaml` нет писателя и дерева с комментариями) |

## Схема

`ours schema` описывает ключи, но не значения: у листовых полей пустые схемы
(`crates/native-config/src/schema.rs`). Типы, перечисления и ссылки проверяет только загрузчик.
Оценка: сделать — типы из таблиц полей derive-макроса.
