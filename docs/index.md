---
hide:
  - toc
---

English | [Русский](ru/index.md)

# ours

<div class="ours-home" markdown>

A proxy kernel for Linux servers and routers. Speaks the sing-box and Xray protocols, ships as
one static binary, and builds from only the features you pick.
{ .lead }

```sh
curl -fsSL https://janeblower.github.io/ours/install.sh | sh
```

Debian, Ubuntu and OpenWrt; x86_64 and aarch64. The script asks before it changes anything.
[Other ways](usage/install.md)
{ .ours-small }

## Documentation

<div class="ours-cols" markdown>

<div markdown>

### Get started

- [Install](usage/install.md)<span>Release binaries, x86_64 and aarch64</span>
- [First config](usage/first-config.md)<span>A VLESS + REALITY server and its client</span>
- [Examples](usage/examples/README.md)<span>VPS, router, desktop</span>
- [Coming from sing-box](usage/migration.md)<span>What maps to what</span>

</div>

<div markdown>

### Guides

- [Routing](usage/config/route/README.md)<span>Rules, rule-sets, groups</span>
- [DNS](usage/config/dns/README.md)<span>Upstreams, FakeIP, adblock</span>
- [Subscriptions](usage/config/subscriptions/README.md)<span>Links, Xray, Clash</span>
- [Build your own](usage/build.md)<span>Pick features, fork, release</span>

</div>

<div markdown>

### Reference

- [Protocols](usage/protocols/README.md)<span>Inbounds and outbounds</span>
- [Transports](usage/transports/README.md)<span>WS, gRPC, HTTP, XHTTP</span>
- [Configuration](usage/config/README.md)<span>Every section and field</span>
- [CLI](usage/cli.md) · [Admin API](usage/config/admin.md)<span>Commands and endpoints</span>

</div>

</div>

## Compared

<div class="ours-num" markdown>

| | ours | sing-box | Xray |
|---|---|---|---|
| VLESS + REALITY + Vision, upload, Gbit/s | **19.3** | 12.0 | 9.7 |
| VLESS + REALITY + Vision, download, Gbit/s | **9.8** | 6.0 | 4.6 |
| Trojan + TLS, upload, Gbit/s | **19.3** | 12.3 | 12.1 |
| Shadowsocks 2022 (AES-128-GCM), upload, Gbit/s | **18.8** | 11.7 | 9.6 |
| CPU per GB, VLESS + REALITY + Vision, s | **0.30** | 0.53 | 0.71 |
| Memory per connection, KiB | **16** | 110 | 149 |
| Memory at idle, MiB | **12.9** | 58.6 | 34.1 |

</div>

One CPU core per proxy on each side, two cloud machines with a link of about 19 Gbit/s, iperf3 with
4 streams, median of three runs; memory is the client-side proxy's. 19.3 is the link, not ours; the
ceiling of download over TLS is about 9.8, as the client decrypts. ours master `f4a8d82f`, sing-box
1.14.7, Xray 26.11.9, December 2026. [How we measure](architecture/testing/benchmarks.md)
{ .ours-small }

</div>
