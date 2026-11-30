[English](../../../usage/protocols/redirect.md) | Русский

# `redirect` (только inbound)

Прозрачный прокси Linux для TCP: принимает соединения, которые nftables/iptables перенаправили
на него правилом `redirect` (или `dnat`), и маршрутизирует каждое к исходному адресу назначения
(`SO_ORIGINAL_DST`, IPv4 и IPv6). Совместим с `redirect` sing-box. В отличие от
[`tproxy`](tproxy.md) не нужны policy routing и модули TPROXY, но UDP не принимается.

## Поля

Только адрес `listen: хост:порт`; сокетные настройки — блок [`listener`](../blocks/listen.md).

## Не поддерживается

`detour` и `netns` в полях прослушивания — `not implemented yet`.

## Пример

```yaml
inbounds:
  redirect-in:
    redirect:
      listen: ":7892"
outbounds:
  direct:
    direct:
route:
  final:
    outbound: direct
```

Правило nftables, которое отправляет TCP с `br-lan` на этот вход:

```
table inet redirect {
	chain prerouting {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "br-lan" fib daddr type local return
		iifname "br-lan" meta l4proto tcp redirect to :7892
	}
}
```
