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

!!! warning "Placeholder"
    These numbers are not measured yet. They will be replaced with the results of the benchmark.

<div class="ours-num" markdown>

| 4 vCPU × 25%, VLESS + REALITY | ours | sing-box | Xray |
|---|---|---|---|
| Throughput, Gbit/s | TBD | TBD | TBD |
| CPU per Gbit/s | TBD | TBD | TBD |
| Memory at idle, MB | TBD | TBD | TBD |
| Binary, MB (router build) | TBD | — | — |

</div>

[How we measure](architecture/testing/benchmarks.md)
{ .ours-small }

</div>
