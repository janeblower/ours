[English](../../../architecture/libs/geodat.md) | Русский

# ours-geodat

`libs/geodat` — файлы геоданных V2Ray/Xray: `geosite.dat` (коды, у каждого свои домены) и
`geoip.dat` (коды, у каждого свои префиксы адресов), protobuf по `routercommon.proto` v2fly и
`geodat.proto` Xray.

## Устройство

- `Selector::parse` — то, что Xray пишет после `geosite:` и `geoip:`: `cn`, `google@cn` (домены со
  всеми атрибутами после `@`), `!cn` (адреса вне префиксов).
- `visit` обходит записи одного элемента без копирования; `find` собирает их в `Entry`; `codes` —
  список кодов файла.
- `Reader` читает файл по одному элементу и пропускает ненужные непрочитанными: в памяти не больше
  самого большого нужного элемента; `decode` разбирает то, что он отдаёт.
- Элемент находится по коду без разбора остальных: Xray пишет код первым.

## Кто использует

`ours-mod-router` (`rule-set-dat`): rule-set формата `dat`.

## Тесты

`src/tests.rs`; fuzz-цели `read` и `roundtrip` в `libs/geodat/fuzz`.
