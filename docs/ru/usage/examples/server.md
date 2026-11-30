[English](../../../usage/examples/server.md) | Русский

# Сервер на VPS

Сервер с двумя входами на порту 443: VLESS с REALITY по TCP и Hysteria 2 по UDP. REALITY не
нужен сертификат: тому, у кого нет ключа, сервер отвечает как настоящий сайт. Hysteria 2 работает
поверх QUIC и быстрее на сетях с потерями, но ему нужен сертификат своего домена. Клиент
пробует REALITY и переходит на Hysteria 2, если тот не отвечает.

Нужны: VPS с Linux, домен `vpn.example.com`, указывающий на него (только для Hysteria 2), и
сертификат этого домена, например от Let's Encrypt (`certbot certonly --standalone -d
vpn.example.com`).

## Ключи

На любой машине:

```sh
ours generate reality-keypair   # PrivateKey — серверу, PublicKey — клиенту
ours generate uuid              # uuid пользователя
ours generate rand 8 --hex      # short_id
ours generate rand 16 --base64  # пароль Hysteria 2
```

Для `handshake.server` и `sni` REALITY выберите чужой сайт с TLS 1.3, доступный из сети
клиента и не заблокированный в ней; не свой домен. Хорошо, если он близко к VPS.

## Сервер

`/etc/ours/config.yaml`:

```yaml
log:
  level: info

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
  hy2-in:
    hysteria2:
      listen: ":443"
      users:
        - name: alice
          password: UL7HLbpgC79KYDw2Bkt1AA==
      masquerade: https://www.example.com/
      tls:
        certificate_path: /etc/ours/cert.pem
        key_path: /etc/ours/key.pem

outbounds:
  direct:
    direct:

route:
  rules:
    - match:
        ip_is_private: true
      to: block
  final:
    outbound: direct
```

- Оба входа на `:443`: VLESS слушает TCP, Hysteria 2 — UDP, они не мешают друг другу.
- Правило с `ip_is_private` не даёт клиентам ходить через сервер в его локальную сеть и на
  `127.0.0.1`.
- `masquerade` — что Hysteria 2 отвечает обычному браузеру, пришедшему на `https://vpn.example.com`
  по HTTP/3: здесь содержимое чужого сайта.
- Пользователей можно добавлять списком; `name` попадает в журнал и в дашборд.

Сертификаты Let's Encrypt лежат в `/etc/letsencrypt/live/vpn.example.com/fullchain.pem` и
`privkey.pem`: укажите эти пути или скопируйте файлы. Файлы перечитываются при изменении, так что
продление сертификата не требует перезапуска.

Проверка и запуск службой (unit — [Установка](../install.md#запуск-как-служба)):

```sh
ours check -c /etc/ours/config.yaml
sudo systemctl enable --now ours
```

В файрволе VPS откройте 443/tcp и 443/udp.

## Клиент

```yaml
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080

outbounds:
  reality:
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
  hy2:
    hysteria2:
      server: vpn.example.com:443
      password: UL7HLbpgC79KYDw2Bkt1AA==
      tls:
        sni: vpn.example.com
  direct:
    direct:

groups:
  proxy:
    members: [reality, hy2]
    rank: order

route:
  rules:
    - match:
        ip_is_private: true
      to:
        outbound: direct
  final:
    group: proxy
```

- `rank: order` — первый участник, который отвечает на пробы: REALITY, а если он недоступен —
  Hysteria 2 ([группы](../config/groups.md)).
- У REALITY `sni` — тот же чужой сайт, что на сервере, у Hysteria 2 — ваш домен.
- Вместо ours на любой стороне может быть sing-box или Xray с теми же значениями.

Проверка с клиента:

```sh
ours run -c client.yaml
curl -x socks5h://127.0.0.1:1080 https://www.example.com/
```

Если соединения не идут — [Неполадки](../troubleshooting.md).
