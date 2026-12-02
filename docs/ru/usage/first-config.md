[English](../../usage/first-config.md) | Русский

# Первый конфиг

Сервер VLESS + REALITY на VPS и клиент к нему: на каждой стороне один вход, один выход и маршрут.
REALITY не нужны ни домен, ни сертификат: тому, у кого нет ключа, сервер кажется настоящим сайтом.

## Как устроен файл

Конфигурация — один YAML-файл. `inbounds` принимают соединения, `outbounds` отправляют их, `route`
решает, через какой выход пойдёт соединение. Входы и выходы — словари: ключ — имя (тег), внутри
ключом блока стоит протокол. Все секции — в [Конфигурации](config/README.md).

## Ключи

На любой машине с ours:

```sh
ours generate reality-keypair   # PrivateKey — серверу, PublicKey — клиенту
ours generate uuid              # uuid пользователя
ours generate rand 8 --hex      # short_id
```

Для `handshake.server` и `sni` выберите чужой сайт с TLS 1.3, доступный клиенту, — не свой домен.

## Сервер

`/etc/ours/config.yaml`:

```yaml
inbounds:
  vless-in:
    vless:
      listen: ":443"
      users:
        - name: alice
          uuid: 88a58c49-bc95-4797-835b-883e345536d5
          flow: xtls-rprx-vision
      tls:
        sni: www.example.com
        reality:
          handshake:
            server: www.example.com:443
          private_key: gDYKEVP_HyaNvNgoRnAUMw7XBbTY9YPyFjJVuGcNm34
          short_id: [2c97154e0c1ce004]

outbounds:
  direct:
    direct:

route:
  final:
    outbound: direct
```

## Клиент

Локальный прокси SOCKS5 и HTTP на порту 1080, который отправляет всё на сервер:

```yaml
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080

outbounds:
  proxy:
    vless:
      server: vpn.example.com:443
      uuid: 88a58c49-bc95-4797-835b-883e345536d5
      flow: xtls-rprx-vision
      tls:
        sni: www.example.com
        utls:
          fingerprint: chrome
        reality:
          public_key: 7r2W5J3jxGzHWeG2i3PcD3w9hZNkQzrCiyyCgWn4LTc
          short_id: 2c97154e0c1ce004

route:
  final:
    outbound: proxy
```

`server` — адрес вашего VPS; `uuid`, `sni` и `short_id` те же, что на сервере, `public_key` — пара
к `private_key` сервера. Любая из сторон может быть sing-box или Xray с теми же значениями.

## Проверка и запуск

```sh
ours check -c config.yaml   # читает файл, ничего не открывает
ours run -c config.yaml
curl -x socks5h://127.0.0.1:1080 https://www.example.com/
```

`check` называет строку и столбец ошибки. На сервере откройте 443/tcp в файрволе и запустите ours
как службу ([Установка](install.md#запуск-как-служба)).

## Дальше

- [Примеры](examples/README.md): сервер с запасным протоколом, роутер, клиент с подпиской.
- [Маршрутизация](config/route/README.md): какие соединения идут через прокси, а какие напрямую.
- [Неполадки](troubleshooting.md), если соединения не проходят.
