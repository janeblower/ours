[English](../../../architecture/how-to/README.md) | Русский

# Как добавить

Пошаговые инструкции для типовых расширений. Каждая опирается на существующий модуль как
образец; пути и имена — из текущего кода.

| Задача | Образец | Файл |
|---|---|---|
| Новый модуль в бинарнике: крейт, `MODULE`, feature, `LIST`, `requires` | любой `modules/*/*` | [module.md](module.md) |
| Протокол: inbound и/или outbound | `modules/protocols/block`, `modules/protocols/socks`, `modules/protocols/trojan` | [protocol.md](protocol.md) |
| Транспорт: вариант блока `transport` | `modules/transports/ws` | [transport.md](transport.md) |
| Условие правила в `match` | `modules/routing/rule-process` | [rule-condition.md](rule-condition.md) |
| Секция верхнего уровня | `modules/system/ntp` | [section.md](section.md) |
| Формат подписки | `modules/config/subscriptions/src/links.rs` | [subscription-format.md](subscription-format.md) |

Любое расширение — это модуль или часть модуля, поэтому начинать с [module.md](module.md):
остальные инструкции ссылаются на него за шагами сборки и проверки.

## Общие правила

- Модуль общается с ядром только через контракт `ours-api` (`Module`, `Provide`, сервисы);
  от `ours-kernel` модуль зависеть не может — см. [Контракт](../contract/README.md),
  [Слои](../layers.md).
- Совместимость с sing-box 1.14.4 (а для VLESS-расширений — с Xray) — по поведению на проводе;
  YAML-формат свой. Отличия описываются в [differences](../differences/README.md).
- После изменения — минимальный набор проверок из [Проверок](../testing.md): тесты крейта,
  `tests/layers.py`, `tests/features.py`, при новом сетевом поведении — E2E-сценарий, который
  проходит и на эталоне (`PROXY=sing-box`).
- Описание нового модуля — `docs/architecture/modules/<имя>.md` (см.
  [Модули](../modules/README.md)).
