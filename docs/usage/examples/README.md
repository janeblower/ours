English | [Русский](../../ru/usage/examples/README.md)

# Ready configurations

Complete configurations for typical tasks: copy one, replace the values, check it with
`ours check`. Each of them passes `ours check` for this version.

| Task | Page |
|---|---|
| Your own server on a VPS: VLESS with REALITY and Hysteria 2, and a client for it | [Server on a VPS](server.md) |
| Router: all LAN traffic through a subscription, your own sites directly | [Router](router.md) |
| Router: sites from lists through your own VPS or WARP, ad blocking, access from outside | [Router with its own exits](router-full.md) |
| Computer: a local proxy, a subscription, choosing the server in the dashboard | [Client with a subscription](desktop.md) |

The keys, UUIDs and passwords in the examples are made up: create your own with
[`ours generate`](../cli.md#generate). The domains `example.com`, `example.org` and the addresses
from `192.0.2.0/24` are placeholders.

If something does not work, see [Troubleshooting](../troubleshooting.md); what is missing compared
to sing-box and Xray is in [Limitations](../limitations.md).
