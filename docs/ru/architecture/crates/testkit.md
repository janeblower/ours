[English](../../../architecture/crates/testkit.md) | Русский

# ours-testkit

`crates/testkit` — помощники для тестов модулей и бинарника.

## API

- `config(text, decoders) -> Config` — нативная конфигурация, загруженная так, как её берёт
  ядро, с блоками, которые декодировали модули; паникует с позицией ошибки.
- `try_config(text, decoders) -> Result<Config, String>` — то же, с ошибкой.
- `free_port()` — loopback-порт, свободный и для TCP, и для UDP, из 20000–32000: ниже
  эфемерного диапазона Linux (32768–60999), потому что порт от `bind(0)` может достаться
  исходящему сокету другого теста раньше, чем тестируемый сервер его займёт. Функция
  закрывает оба сокета перед возвратом, поэтому другой процесс всё ещё может занять порт.
  Если слушатель создаёт сам тест, привяжите его к порту 0 и узнайте адрес, не закрывая сокет.
- `duplex(capacity) -> (Stream, DuplexStream)` — поток входа и его собеседник в памяти.
- `datagrams() -> (Box<dyn PacketConn>, Datagrams)` — поток датаграмм входа и его клиент в
  памяти. `Datagrams::send(payload, to)` шлёт датаграмму, как клиент шлёт её на `to`;
  `Datagrams::recv()` ждёт до 5 с ответа и адреса, с которого он пришёл.
- `Recorder` — `Dispatch`, который отправляет в канал каждый переданный ему поток
  (`Routed::Stream` или `Routed::Packet`, с метаданными); `connect` отклоняет.
- `serve(inbound) -> Served` — вход, которому соединения и датаграммы подаются через
  `Inbound::inject` и `Inbound::inject_packet`, а не через слушающие сокеты; диспетчер у него —
  `Recorder`. `Served::connect(source)` даёт конец соединения со стороны клиента,
  `Served::send_packets(source)` — конец потока датаграмм; `Served::routed()`, `routed_stream()`
  и `routed_packet()` ждут до 5 с того, что вход передаст дальше. Так обслуживается только вход,
  реализующий `inject` (для `connect`) или `inject_packet` (для `send_packets`); для остальных
  они возвращают `Unsupported`.
- `hostile_inputs(frame, parse)` — подаёт разбору обрезанные, испорченные и дополненные копии
  верного кадра и называет случай, на котором он паникует.
- `forms::stream(reads, writes, capacity) -> (Stream, DuplexStream, Arc<Calls>)` — поток протокола
  в памяти, который читает в заданной форме буфера (`Pieces`, отклоняющий одно чтение после каждого
  пятого куска, `Ranges` между пятибайтовыми заголовками или `Copy`) и пишет в заданной (`Owned { fill }`,
  `Records { fill }` — `fill` говорит, заполняет ли поток сокет через `write_from`, — или `Copy`);
  `Calls` считает вызовы каждой формы.
  `forms::raw(tcp)` — поток протокола над сокетом, сырой в обе стороны. Для теста релея по всем
  парам форм.
- `skip_unless(capability, available)` — запускать ли тест, которому что-то нужно от окружения.
  Без этого тест пропускается с сообщением ``skipping: `<capability>` is unavailable``; если
  `OURS_EXPECT=<имена>` (через запятую) его называет, тест вместо этого паникует, чтобы сломанный
  стенд не прошёл молча. Им пользуются тесты kTLS и zerocopy.
- `transport` — общее для тестов транспортов и протоколов: `pair()` (два конца loopback-соединения
  TCP), `echo`, `echo_server`, `exchange`, `round_trip` (обмены большими объёмами).

YAML принимает flow-синтаксис JSON, поэтому короткая конфигурация пишется в строку:

```rust
let text = r#"{"outbounds": {"out": {"direct": null}}, "route": {"final": {"outbound": "out"}}}"#;
let options = ours_testkit::config(text.as_bytes(), &MODULES.decoders());
```

Тесту одного входа не нужны ни ядро, ни другие модули (примеры: `tcp_gets_through` в `trojan`,
`one_udp_flow_carries_several_destinations` в `shadowsocks`):

```rust
let mut served = ours_testkit::serve(inbound);
let client = served.connect("192.0.2.1:1234".parse()?)?;
// клиент говорит по протоколу в `client`
let (stream, metadata) = served.routed_stream().await;

let mut client = served.send_packets("192.0.2.1:1234".parse()?)?;
client.send(&datagram, server);
let (conn, metadata, idle) = served.routed_packet().await;
```

Типичный тест модуля (`modules/system/ntp/tests/instance.rs`) объявляет свой `LIST` модулей,
строит `Modules::new(LIST)` и экземпляр ядра `Instance::new(&options, &MODULES)`.

## Кто использует

Только как dev-зависимость: большинства модулей, `ours-kernel`, `ours-relay` и бинарника.

## Особенности

Зависит от `bytes`, `ours-api`, `ours-bufpool`, `ours-native-config` и `tokio`; тесту остаётся самому подключить `ours-kernel` и
нужные модули в `[dev-dependencies]`.
