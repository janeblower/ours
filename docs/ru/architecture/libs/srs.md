[English](../../../architecture/libs/srs.md) | Русский

# ours-srs

`libs/srs` — бинарный формат rule-set sing-box (`.srs`, `common/srs` 1.14.4) и матчеры, в
которых хранятся его правила.

## Формат

`SRS`, байт версии (`VERSION_CURRENT`), затем zlib-поток: число правил и сами правила.
Обычное правило — список элементов (байт типа и значения), завершённый `0xff` и флагом
инверсии; логическое — режим, правила и флаг инверсии.

## API

- `read` (модуль `binary`, feature `binary`) — файл → `RuleSet { rules: Vec<Rule> }`;
  `Rule` — `DefaultRule` или `LogicalRule`.
- `write` (feature `binary`) — правила → файл `.srs` заданной версии, как `srs.Write` sing-box;
  им пишет rule-set'ы `router`.
- `succinct` — succinct-trie sing (`common/domain/set.go`, по openacid/succinct): LOUDS-битовая
  карта, метка на ребро, бит листа на узел. Домены хранятся перевёрнутыми, поиск идёт с
  последней метки. `Matcher` (домены), `AdGuardMatcher` (правила AdGuard): `read`, `matches`,
  `dump`, `build`.
- Выборка (`select`) идёт от образца каждой 256-й единицы, а не двоичным поиском по всем словам;
  дерево строится обходом в ширину с очередью из одного-двух уровней, ключи — любые `AsRef<[u8]>`
  (срезы одного буфера, без выделения на ключ).
- `IpSet`/`Prefix` — адреса как диапазоны (`from_ranges`, `contains`, `ranges`).
- `varbin` — примитивы формата как sing `varbin` и Go `encoding/binary`: uvarint, big-endian,
  срезы с длиной.

## Устойчивость к повреждённым файлам

- Длине не верят: срезы растут по мере поступления элементов, поэтому файл, заявивший больше,
  чем содержит, падает на конце, а не выделяет заявленное.
- Поиск в множестве, прочитанном из файла, трогает только то, что подтвердила проверка
  заголовка; дальше — несовпадение, а не паника.

## Features

`default = ["binary"]`; `binary` тянет `flate2`. Без неё остаются матчеры (inline rule-sets).
Бинарник: `rule-set-binary` → `ours-mod-router/rule-set-binary`.

## Кто использует

`ours-mod-router` (необязательная зависимость) и `ours-mod-adblock` (читает списки `.srs`).

## Тесты и фаззинг

- `libs/srs/tests/sing_box.rs` — файлы, записанные `srs.Write` sing-box 1.14.4 (в
  `libs/srs/tests/data/`), и что он из них читает и как матчит.
- `libs/srs/tests/mutations.rs` — те же файлы со случайными, но воспроизводимыми мутациями:
  ошибка или правила, которые матчат без паники.
- `libs/srs/tests/write.rs` — правила, прочитанные из файлов sing-box, записываются обратно так
  же, как их записал sing-box; версия отказывается от элементов новее себя.
- `libs/srs/tests/model.rs` — матчеры доменов против своих правил, проверенных по одному.
- `libs/srs/fuzz` — cargo-fuzz цели `read` и `matcher`.
