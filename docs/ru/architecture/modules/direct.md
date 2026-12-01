[English](../../../architecture/modules/direct.md) | Русский

# `direct`

Outbound `direct` соединяется с назначением сам: домен разрешается через DNS экземпляра или
берутся адреса, найденные действием `resolve`. Inbound `direct` принимает соединения и пакеты на
свой адрес и отправляет их в `override_address`/`override_port` или, без них, на сам этот адрес.

| | |
|---|---|
| Крейт | `ours-mod-direct`, `modules/protocols/direct` |
| Features бинарника | `direct-inbound`, `direct-outbound` (`direct` включает обе) |
| Features крейта | нет |

## `requires`

`dial` — outbound целиком построен на `Dialer` из фабрики, которую публикует `dial`
(`ours_config::dial`): bind, `netns`, метка, стратегия
сети, гонка семейств.

## `provides`

- `Provide::Blocks { section: "outbounds", key: "direct", blocks: ["dial"] }` — outbound берёт
  блок `dial`; inbound блоков не берёт.
- `Provide::Inbound { key: "direct" }`, `Provide::Outbound { key: "direct" }` и их `Schema`
  (`inbounds.direct`, `outbounds.direct`); опции — общие `ours_api::options::Direct*Options`.

Синтаксис: [`direct`](../../usage/protocols/direct.md).

## Зависимости

`ours-relay`, `ours-net-sys`, `ours-bufpool`, `ours-api`, `ours-codec`.

## Устройство

- `src/lib.rs` — `DirectOutbound`, `build_context` (диалер из контекста; `detour` в direct
  отклоняется — прямой outbound никуда не перенаправляет).
- `src/inbound.rs` — `DirectInbound`: TCP и UDP; ответы UDP — через `ReplySender`. UDP-поток,
  который другой вход отдаёт как свой `detour` (`inject_packet`), считает адрес, на который слал
  клиент, адресом входа, и ответы приходят с него. Слушатели `dns.listen` модуль [`dns`](dns.md) поставляет именно как inbound'ы `direct`.

## Особенности

- Прямой outbound отдаёт relay голый TCP-сокет — путь splice без копирования в userspace.
- Inbound: `detour` и прослушивание в `netns` пока отклоняются при сборке.

## Тесты

Юнит-тесты в `src/lib.rs`. Как цель relay `direct` используется почти во всех end-to-end тестах
протоколов (`modules/protocols/*/tests/`), а также в тестах `dns` и `router`.
