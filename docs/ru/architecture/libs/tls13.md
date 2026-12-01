[English](../../../architecture/libs/tls13.md) | Русский

# ours-tls13

`libs/tls13` — свой TLS там, где rustls не подходит: клиент TLS 1.3 с ClientHello браузера
(uTLS-отпечатки) и REALITY, сервер REALITY, соединения, записи которых шифрует ядро (kTLS),
фрагментация ClientHello и общие для них проверки сертификатов. Обычный TLS (сервер,
клиент без отпечатка) — rustls в `ours-mod-tls`.

## Модули

- `hello`, `presets` — ClientHello пресета так, как его строит uTLS (metacubex/utls v1.8.7,
  как в sing-box 1.14.4): GREASE BoringSSL, перемешивание расширений Chrome, padding, GREASE
  ECH; после HelloRetryRequest — тот же hello с одним key share и cookie. Пресеты: Chrome 133,
  Firefox 148 (как в uTLS Xray: ключ X25519 — половина гибридного), Edge 85, Safari 16.0, iOS 14,
  QQ 11.1; `randomized` — Chrome 133 или 131 раз на процесс (`preset`/`by_name`).
  360 7.5 и Android 11 OkHttp — только TLS 1.2, которого этот клиент не говорит.
- `handshake` — клиентская сторона полного рукопожатия TLS 1.3 (RFC 8446) с HRR; без PSK и
  early data; сервер с более старой версией — ошибка. `connect`, `connect_with_limit`,
  `Config`, `RealityClient`.
- `reality`, `server` — REALITY Xray, как в sing-box 1.14.4: клиент прячет версию, время и
  short ID в session ID (AES-256-GCM под ключом X25519, весь ClientHello — AAD); сервер
  (`RealityServer`) пропускает ClientHello к настоящему сайту (`dest`), доказавшему себя
  клиенту отвечает своим рукопожатием поверх ServerHello сайта с записями той же длины,
  остальных молча проксирует к сайту. `browse` — поход к сайту за образцом. С ключом ML-DSA-65
  (`mldsa65Seed` Xray) сертификат сервера несёт подпись обоих hello; клиент с открытым ключом
  (`mldsa65Verify`) её проверяет. Время в session ID — по `ours_ntp_wire::clock`.
- `schedule`, `record`, `kx`, `codec` — key schedule на HMAC (секреты остаются доступны для
  kTLS и REALITY), записи AEAD, обмен ключами X25519/P-256/P-384/X25519MLKEM768, разбор.
  `RUSTLS_X25519MLKEM768` — та же гибридная группа для rustls (в rustls она есть только с
  aws-lc-rs): ML-KEM-768 из `ml-kem`, X25519 из ring. Ключ инкапсуляции клиента, не прошедший
  проверку FIPS 203, — неверная доля, здесь и в сервере REALITY.
- `conn::TlsStream` — установленное соединение: данные, сообщения после рукопожатия (тикеты,
  KeyUpdate), close_notify. Запись от целой записи (16 КиБ) и больше запечатывается в пачку
  (до 16 записей): каждая запись в своём слоте, открытый текст кладётся с тем же сдвигом по
  модулю 64, что и у источника (musl `memcpy` между адресами с разным остатком по модулю 8
  в 1.7–3 раза медленнее), пачка уходит одним `writev`. `poll_write_from` даёт источнику (`readv` релея)
  прочитать открытый текст прямо в слоты пачки, и записи запечатываются на месте — без копии
  из буфера релея. `poll_write_records` берёт чужой буфер (`ours_bufpool::Buf`), где пишущий
  сам разложил открытый текст записей с местом под заголовок и тег (`record_room`), — так
  HTTP/2 отдаёт кадры DATA, — запечатывает их там же и отправляет. Меньшие записи и потоки без векторной записи идут подряд в один буфер.
  Буферы записей и пачек соединение держит, только пока двигает данные; свободные лежат в
  поточном кэше `ours-bufpool` (`take_initialized`/`recycle_vec`) и подрезаются вместе с ним.
- `ktls` — передача ключей ядру (`kernel_tx`/`kernel_rx`) после рукопожатия — своего или
  rustls; до передачи все уже прочитанные записи расшифровываются здесь, а недочитанная
  дочитывается: ядро должно начать с границы записи (`Boundary`). KeyUpdate требует ядра со
  сменой ключей (Linux 6.14); на старом ядре соединение падает с ошибкой, а не продолжает на
  старых ключах. Секреты rustls — через `KeyLog`.
- `fragment` — фрагментация первого ClientHello; зашифрованные записи не трогаются.
- `verify` — проверка сертификата пира: по корням, по закреплённым ключам или никак; время
  проверки — `ours_ntp_wire::clock` (поправка сервиса `ntp`), для rustls — `verify::Time`.
- `keypair` — самоподписанный сертификат на имя клиента (ECDSA P-256, а не RSA 2048 Go:
  слишком медленно на каждое имя); `mldsa65_public_key` — открытый ключ ML-DSA-65 по seed, как
  его печатает `xray mldsa65`.

## Features

- `implementation` (по умолчанию) — всё выше; зависимости `rustls`, `tokio-rustls`, `ring`,
  `webpki`, `x25519-dalek`, `ml-kem`, `ml-dsa`, `brotli-decompressor`, `flate2`, `ruzstd`
  (сжатие сертификатов), `ours-ntp-wire` (время) и др.
- `unstable-ktls` — `ours-ktls-sys` и `nix`; включает `implementation`.
- Без `implementation` остаётся `stub`: необитаемые `NoTlsStream`/`KernelStream`, чтобы
  интерфейс splice компилировался без реализации.

## Кто использует

`ours-mod-tls` (через свои features `implementation`/`unstable-ktls`) и `ours-api` (типы потоков).

## Тесты

Юнит-тесты в `src/`, в том числе сверка ClientHello с `src/testdata/utls-hellos.txt` и
сертификата REALITY с подписью ML-DSA-65 с тем, что делает Go и Xray
(`src/testdata/reality-mldsa65.txt`).
Рукопожатия, REALITY и kTLS end-to-end — в `modules/system/tls/tests/`.

Цели фаззинга `client_hello` и `server_message` в `libs/tls13/fuzz/` проверяют разбор
ClientHello и серверных сообщений на стороне клиента, включая распаковку сертификатов.
В `libs/wireguard/fuzz/` проверяется классификация одиночных и пакетных датаграмм AmneziaWG.

## Сопровождение

Исходные версии пресетов указаны в `libs/tls13/src/presets.rs`. При смене исходных версий
обновляем ссылки на версии там и на этой странице, а также затронутые эталонные данные
тестов совместимости.

При разборе исправления безопасности TLS проверяем, какие пути затрагивает ошибка.
Проверяем `ours-tls13` и пути rustls в `ours-mod-tls` и `ours-quic`. Для исправлений HTTP
проверяем реализацию HTTP/2 в `libs/h2`, реализацию HTTP/3 в `libs/quinn-ext` и интеграцию
DoH3 в `modules/dns/dns`. Найти потребителей помогают [описание форка QUIC](../build.md#форк-quinn)
и [контракт транспорта](../how-to/transport.md).
