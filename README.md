# ours

[Русская версия](README.ru.md)

**A proxy platform for Linux that you change while it runs.** One static Rust binary that
speaks VLESS/REALITY, Trojan, Shadowsocks 2022, Hysteria 2, TUIC, AnyTLS, ShadowTLS, WireGuard
and more, interoperates on the wire with sing-box and Xray, and reloads any part of its
configuration without dropping the connections that didn't need to change.

## Why ours

**Live reload, for real.** `SIGHUP`, `--watch`, a click in the dashboard or a subscription update
rebuild only the components whose settings changed. Every live connection is re-checked against
the new rules: the ones that would now go elsewhere are rerouted or closed, the rest keep flowing.
You decide per inbound, outbound or rule what survives a reload, and
`ours check --diff` shows what will be rebuilt before you apply it.

**See why any connection went where it went.** Reload has to know how each connection was routed,
so ours keeps that answer for every one of them: the inbound, the domain (from the request,
fakeip or sniffing), the chain of groups and outbounds, and the step-by-step trace of the rules
that decided it. Open a connection in the dashboard and jump straight to the rule that matched.
`ours explain` gives the same trace for a connection or a DNS query that hasn't happened yet.

**A dashboard inside the binary.** No Node, no separate web server, no extra container:
`--dashboard 127.0.0.1:9090` and you get live connections, groups and probes, subscriptions,
an adblock DNS with query log, and a YAML editor over a graph of your configuration. Edit, check,
see which connections a change would touch, apply — and roll back if you don't like it.

**Take out anything you don't use.** ours is a small kernel plus modules: every protocol,
transport and subsystem is its own Cargo feature, and inbound and outbound build separately.
Need only a VLESS client behind a SOCKS port on a router? Turn the rest off in a copy of
`build.toml` and build exactly that:

```sh
python3 dist/build.py --config router.toml
```

See [Building without unneeded protocols](docs/usage/install.md#building-without-unneeded-protocols).

**Fast where the kernel can help.** Its own TLS 1.3 stack with browser fingerprints for uTLS
and REALITY, kernel TLS and `splice` on the data path, transparent proxying (TPROXY, redirect,
TUN) with nftables set up by the process itself. Static musl build runs on any Linux, OpenWrt
included.

**AES-GCM for WireGuard and AmneziaWG.** I also added a choice of transport cipher: besides
ChaCha20-Poly1305, tunnel data can be encrypted with AES-GCM-128 or AES-GCM-256 — faster and
cheaper per byte on CPUs with AES instructions. The cipher is negotiated in the handshake, fully
backward compatible: packet sizes don't change, and vanilla WireGuard and AmneziaWG peers simply
stay on ChaCha20. The scheme comes from my research fork of
[amneziawg-go](https://github.com/janeblower/amneziawg-go/blob/feat/aes-gcm/CIPHERS.md), and ours
interoperates with it both ways; how ours differs from the fork is in the
[documentation](docs/usage/protocols/wireguard.md#ciphers).

**Drop-in on either side.** Client or server can be ours, sing-box or Xray. The configuration is
ours' own YAML; [migrating from sing-box](docs/usage/migration.md) maps one to the other.

## Quick start

Build (needs [rustup](https://rustup.rs), a C compiler and `make`; no prebuilt binaries yet):

```sh
cargo build -p ours --release
```

A local SOCKS5/HTTP proxy, `config.yaml`:

```yaml
inbounds:
  local:
    mixed:
      listen: 127.0.0.1:1080

outbounds:
  direct:
    direct:

route:
  final:
    outbound: direct
```

Run it with the dashboard and live reload:

```sh
./target/release/ours run -c config.yaml --watch --dashboard 127.0.0.1:9090
```

Open the `Dashboard: http://127.0.0.1:9090/#token=…` link it prints, then send some traffic:

```sh
curl -x socks5h://127.0.0.1:1080 https://www.example.com/
```

The connection shows up in the dashboard with its route trace. Edit `config.yaml` — ours picks
the change up without a restart.

Next: a [VLESS + REALITY server and client](docs/usage/examples/server.md),
a [router setup](docs/usage/examples/router.md), [all ready configurations](docs/usage/examples/README.md).

## Status

Version 0.1.0, no releases yet, Linux only. Until 1.0 a minor release may change the
configuration format, the command line or the Admin API; every such change is in
[CHANGELOG.md](CHANGELOG.md) with what to write instead.

## Documentation

- [Installation](docs/usage/install.md): build options, platforms, kernel requirements, service setup
- [Usage](docs/usage/README.md): command line, configuration, protocols, transports, dashboard
- [Limitations](docs/usage/limitations.md): what sing-box and Xray have and ours does not
- [Architecture](docs/architecture/README.md): for those changing the code

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## License

GPL-3.0-or-later, without warranty ([LICENSE](LICENSE)). Parts of the code were written from the
sources of sing-box, the sing-* libraries, Xray-core, REALITY, miekg/dns and other projects;
authors and licenses are in [NOTICE](NOTICE) and [LICENSES](LICENSES).

ours is an independent project, not affiliated with or endorsed by sing-box, Xray, WireGuard or
AmneziaWG. It includes cryptography and traffic obfuscation; users are responsible for the rules
that apply to their use, import and export. There is no published independent audit of its
TLS 1.3, WireGuard or HTTP/2 implementations.
