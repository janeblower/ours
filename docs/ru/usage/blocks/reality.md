[English](../../../usage/blocks/reality.md) | Русский

# REALITY (`tls.reality`)

REALITY — протокол Xray поверх TLS 1.3: сервер не держит своего сертификата, а для
посторонних соединений прозрачно проксирует настоящий сайт (`handshake`). Клиент доказывает
знание ключа в session ID ClientHello и проверяет, что ответил именно этот сервер. Блок
`reality` пишется внутри [`tls`](tls.md); `enabled` не пишется.

Совместим с Xray и sing-box (ключи — X25519 в base64url, как у `xray x25519`).

## Inbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `handshake.server` | `host:port` | обязательно | Сайт, под который маскируется сервер |
| `private_key` | строка | обязательно | Закрытый ключ X25519, base64url |
| `short_id` | список hex-строк | `[""]` | Допустимые short ID, каждый до 8 байт (16 hex-символов) |
| `max_time_difference` | длительность | без проверки | Допустимое расхождение часов клиента и сервера |
| `mldsa65_seed` | строка | — | Seed ключа ML-DSA-65, base64url (`mldsa65Seed` Xray): сервер подписывает им каждое рукопожатие |

`handshake.server` пишется вместе с портом: отдельный `server_port` — ошибка с подсказкой, адрес
без порта — ``reality.handshake: `server` is `host:port` ``.

`tls.sni` у сервера — имя, которое принимается от клиента.

Ограничения сервера: в `tls` нельзя задать `certificate*`, `key*`, `curve_preferences`, `ech`;
у `handshake` нет полей дозвона (`detour`, `interface` и т. п. — `reality.handshake: dialer
options are not implemented yet`).

## Outbound

| Поле | Тип | По умолчанию | Значение |
|---|---|---|---|
| `public_key` | строка | обязательно | Открытый ключ сервера X25519, base64url |
| `short_id` | hex-строка | `""` | Один из short ID сервера |
| `mldsa65_verify` | строка | — | Открытый ключ ML-DSA-65 сервера, base64url (`mldsa65Verify` Xray): без его подписи сервер не принимается |

Клиенту REALITY обязателен блок [`tls.utls`](tls.md#utls): без него — `uTLS is required by
reality client`. Вместе с REALITY нельзя `verify_names`, `certificate_sha256`, `spoof`;
`disable_sni` — только вместе с `insecure`. Сертификат, который показывает сервер,
проверяется по системному хранилищу, а не по полям `certificate*` блока `tls`.

## Постквантовая защита

Обмен ключами. Отпечатки `chrome`, `firefox` и `randomized` предлагают гибридную группу
`X25519MLKEM768` вместе с X25519; сервер Xray принимает только такой ClientHello, сервер REALITY
здесь и в sing-box — и ClientHello с одним X25519. Сервер выбирает ту группу, что выбрал сайт
`handshake`.

Подпись. Сервер с `mldsa65_seed` кладёт в свой сертификат подпись ML-DSA-65 обоих hello
рукопожатия, как Xray; клиент с `mldsa65_verify` без верной подписи сервер не принимает, клиент
без него проверяет только HMAC, как раньше. Пара ключей — `xray mldsa65`: `Seed` — серверу,
`Verify` — клиентам. `mldsa65_seed` не может совпадать с `private_key`. Сертификат с подписью
длиннее на 3,3 КБ: у сайта `handshake` запись с сертификатом должна быть не короче, иначе
рукопожатие обрывается (`handshake longer than the site's`) — у сайтов с обычной цепочкой из
2–3 сертификатов места хватает. В sing-box этих полей нет.

Метку времени в ClientHello клиент ставит, а сервер сверяет с `max_time_difference`, по времени
[`ntp`](../config/ntp.md), если секция есть.

Над QUIC REALITY не работает. Обычное применение — [VLESS](../protocols/vless.md) с
`flow: xtls-rprx-vision` без транспорта.

## Пример

Сервер:

```yaml
inbounds:
  reality-in:
    vless:
      listen: ":443"
      users:
        - name: alice
          uuid: b831381d-6324-4d53-ad4f-8cda48b30811
          flow: xtls-rprx-vision
      tls:
        sni: www.example.com
        reality:
          handshake:
            server: www.example.com:443
          private_key: SNfL-4rkF6mCzsOtOyo5-4k9mPbc1ASydCIK69G5vXU
          short_id: ["0123456789abcdef"]
          max_time_difference: 1m
          mldsa65_seed: 5sF0Vxp6dDscVVGF4MyGoL7tnhHe5masMuIiOj-bbn8
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
```

Клиент:

```yaml
outbounds:
  reality:
    vless:
      server: de.example.com:443
      uuid: b831381d-6324-4d53-ad4f-8cda48b30811
      flow: xtls-rprx-vision
      tls:
        sni: www.example.com
        utls:
          fingerprint: chrome
        reality:
          public_key: zEb3mQCQL9TQiNCyIDDPXYyJt1_ksA_WqsVztEINyV0
          short_id: "0123456789abcdef"
          mldsa65_verify: 5h0Hr878Trwt991ud58a6riYQdMyys-kDbnqPa7b1y1CtKNBNFS22sgNZy7jG1edGrsEFuA5L4htzOn44R_ErKt0YFBMb1EyFBWFpuY-MCMs4MbL1BKLgxVqYCzQPERtxXCvuSTWBki7x3PK9In1NyffiTAbvuCXGofFrjK-U43VoBnyqJoCmZOvt2mO0kC2N5thAn07BbYQwj7Shpb4AEx6b5jaUUiJ4wRvTDo8IJ1JC9BKMbt3FHwhyfHklQYs-BY-OykYdBdnaljkW51SGi4VMwTklY0aS9zoXGNIGJBrqwkBpBxCEZ_j8lvpoDWzzS69tlPRxtEfPgexW5nxY3ER87hKBUto3XqjJLpOfZbyGI92Z3P_pqGNZAqbhLU5p5t3VKHW6ZyzPQxFm9QQPfkeIMJ15_3G-11CxVO9BDUWCEEbzSTu0-FktTFhNKJKzoXxB3C8CS9PE4rZR1k-tHTjGpaUIORdtNct7WkKiAvnmlUSM9XCvXBhNC80SnqLJ5tLjr3JlsrFBpiche0RVkGQ00OkVBF-kwLB3HT3kQC0KEF5f26vacVNcNsbacqx9tUpAuHKJc5JbjHadNZsAkkdBIVXxXnn-k5KZFtXOq4xaF3oA1-Tnaeg2NNZ0Ao4weGsXJDUpdr9l_XmF8mFrAjF2TtdCJaPAyATW_K-q_XdJips0o4JVa_RHL28vLmBVYjpPVXi3QkeRq1O5uyD-771OT-KbdGiCS7II6bjoi0O8jAAoZST4BhtcQQ_i8_YSnT0VejuejvRAp3WVlc9Vt4NrYj4qZsiTOzMSBseXUCPlfVJgUCwBUoRCw4XR55AMQq7tFGbI0ppKbdQ38AI_iXhCj_0MhWGEVU9JgsNv14dYtwikdboOKBoJwut4X_QmCCtKKbbPHax4xQdzStgaEQ8nlgP_aENC7wlFsjhXnCwrElf-DBki37j8CULQsrKor0vP91HC_r8V7qKiUZji2yLDNW3wFM71czqn9yeqb-OOggH3-BIacEjdWZdncC8phB48GWae8o3EqOUjPuNhw09XgyXQ3EcqR44SoO030822jcbvcu0Lm49onRJD2sZIm96HBsRQ6lAMFuccrSVaeWWVXB3SHLR5M_WHurGjFEnQYDwMVfTE_ld43iEMEhbK29ksGqCk3im3glxwY1K8Pphbi07fvuNFZCVX5TjiwBOUG2-Q0pqs8MiNovLAYpS2js6-JPRGdwc9fVSaFbptgzlNVyjYPf0UtZQNvqP9YpSb5PTCBmtrUeAqyms4614PTq65cEO1d9OZMGO06uGqSOS8ePRqvUmKbMXiwZMugnjYPS0OrC3f33qaFATOUm05HVpq6VNJABvklGpMd3m0H9O7VZfnbf5MppXa6X-MwFUBApDS0CnpwDofOijagxjRTCQepVOeQCLOWbpgyU2E7pb6YGbrLszUaUDtsLhok_hCK6QfBu4RS4zIZNkzRtWZzXczeP0mUoVPlR6xZCjX5vVZ4rXGMWowuaZsJzz8VjrkmH2YEEcI51A4Mp9h29WBGUMmCD90Sz4YKP4706OB9wthaHf0n5U3QA--UP-2xy-FTtfbD3qBXa2X7wLnI1HA9D65QKrtGlSY7fC1AW4EhfNMQIL8BBqmqYowF090i6AzkX1tPHSB_MZePsSHBiMBseoZjFn3gMNwSJY4h0GksfnGToabQ-4dF6MyC_-_P5DsV-YZcYzETSM0R2aBqFx8Dvstv-L8M8Zi3D4f37uoHSo9BJKbzwEV7qfTGuJSkr41N84_p8hHGYMGK8-JX2vT8ft5dSoMLhTDWyu97hmhTSYXdThY6DZwcVq_i74Owd0jvBcH6Y00WlxnBzkK9gBnPGpWSQ-vAO1liu-PYh_73QtcJ12Ewx8gDn9crHOdeEEBUiJQLz0rlGIbCdYNscguFX1RHk7AkI9mqaBoESeuzjDMQqcjd7bEyGdM3VxgP6BVGVKjW4gBjW9_z5_SOeD5epZTWkeyRxfFXD20hzpsINVdrdxpxGI04y46_v5uBgo9KMhJIUkX3C8HPBQaAfzICKIxFoZobZ1DUSH3jIskwqjVj7eT-94ozzzaQ7eFrPP8jnZkCOIBpXqOlWndew_eDGd1ZkiKdAvB4ZOQ84oH4mn1jE-8H96N-aeoSiEYBzSimdpK58q_ni6DC_Eg-claGrBW-ayR2AFFo_t8VOXPqbtfKk8MqxSntc3aYB8sGD2SAmRmJ7Hikv7uRSPeZPu3yOX7K3UtfOfuCkxrZlx1ILuqDHJtoOpOIpGzi16Nnihi_11qBCQVMN2Zi7ztc9XBmUGVs5birNigHnqiPQnmh_OFTV7evrvnjNKzU2nGvboZx72idxSQIOo4z17o8bflmVWM59lxtsARMjDH9WawHjGvKwDnuOVBN31yT0rvWDpSWyxZK1avM6r67_SpXDiXm5vGtSOdYfWaRTDrVdq215Uv9ry1iRyP9UlO9CiOFKsMAdXkhYeG80_ZabuzAzCucRCtSUZLkUsilWxm2uau-2Y21DTMAfZhgz_Fh4nDOZhZzAWuGGLkYYIF2uTXoApsEKs9hQLYWS6MhacRTIF1Yh9UzzLtXR-GMtX4gr5YIM
route:
  final:
    outbound: reality
```

Ключи в примерах — демонстрационные; для своего сервера сгенерируйте пару заново.
