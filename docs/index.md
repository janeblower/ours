---
aside: false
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

<div markdown>

| | ours | sing-box | Xray |
|---|---|---|---|
| VLESS + REALITY + Vision | ↑ <span class="ours-cap" title="the link limit">19.3</span> ↓ 9.8 Gbit/s<br>CPU 0.30 s/GB<br>16 KiB per connection | ↑ 12.0 ↓ 6.0 Gbit/s<br>CPU 0.53 s/GB<br>110 KiB per connection | ↑ 9.7 ↓ 4.6 Gbit/s<br>CPU 0.71 s/GB<br>149 KiB per connection |
| VLESS + TLS + Vision | ↑ <span class="ours-cap" title="the link limit">19.3</span> ↓ 9.8 Gbit/s<br>CPU 0.33 s/GB<br>16 KiB per connection | ↑ 12.3 ↓ 6.1 Gbit/s<br>CPU 0.63 s/GB<br>89 KiB per connection | ↑ 9.9 ↓ 4.6 Gbit/s<br>CPU 0.69 s/GB<br>171 KiB per connection |
| Shadowsocks 2022 (AES-128-GCM) | ↑ 18.8 ↓ 9.6 Gbit/s<br>CPU 0.36 s/GB<br>7 KiB per connection | ↑ 11.7 ↓ 7.6 Gbit/s<br>CPU 0.50 s/GB<br>57 KiB per connection | ↑ 9.6 ↓ 4.1 Gbit/s<br>CPU 0.63 s/GB<br>198 KiB per connection |
| Memory at idle | 12.9 MiB | 58.6 MiB | 34.1 MiB |

</div>

One CPU core per proxy on each side, two cloud machines with a link of about 19 Gbit/s, iperf3 with
4 streams, median of three runs. CPU is the client-side proxy's time per gigabyte of upload; memory
is the client-side proxy's. <span class="ours-cap">19.3</span> is the link's limit, not the core's;
the ceiling of download over TLS is about 9.8, as the client decrypts. ours master `f4a8d82f` (before v0.1.0),
sing-box 1.14.7, Xray 26.11.9, December 2026. [How we measure](architecture/testing/benchmarks.md)
{ .ours-small }

</div>
