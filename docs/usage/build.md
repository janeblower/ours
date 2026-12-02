English | [Русский](../ru/usage/build.md)

# Build your own

Every protocol, transport and subsystem of ours is a separate feature, and the inbound and outbound
of a protocol build separately. [`build.toml`](../../build.toml) in the repository root lists them
all, everything on. Turn off what you don't need and the code is left out of the binary: a router
that only connects to one VLESS server needs a fraction of it.

You don't need a build machine: a fork of the repository builds release binaries with GitHub
Actions.

## Pick the features

Untick what you don't need; the file below follows, ready to copy. Ticking a key ticks what it
needs, unticking one unticks what needs it ([What needs what](#what-needs-what)); `build.py`
pulls in the same whatever the file says.

<div class="ours-picker" markdown></div>

```toml
--8<-- "build.toml"
```

A configuration that uses something the build leaves out fails `ours check` with
``... is not built in`` and the list of what is built. `ours version` prints the features of a
binary.

## What needs what

A key that is on needs the keys of its row, and they need theirs in turn: `dns.udp` needs
`dns.enabled`, which needs `routing.router`. A key not in the table needs nothing. The picker
above follows this table; `tests/test_build_config.py` checks it against the features of
`app/ours/Cargo.toml`.

| Key | Needs |
|---|---|
| `protocols.anytls.inbound`, `protocols.anytls.outbound`, `protocols.hysteria.inbound`, `protocols.hysteria.outbound`, `protocols.hysteria2.inbound`, `protocols.hysteria2.outbound`, `protocols.shadowtls.inbound`, `protocols.shadowtls.outbound`, `protocols.trojan.inbound`, `protocols.trojan.outbound`, `protocols.tuic.inbound`, `protocols.tuic.outbound`, `tls.ktls` | `tls.enabled` |
| `protocols.shadowsocks.v2ray-plugin` | `tls.enabled`, `transports.ws`, `mux.xray` |
| `protocols.vless.mux-cool` | `protocols.vless.inbound` |
| `protocols.tproxy.auto-nft` | `protocols.tproxy.inbound`, `routing.router` |
| `protocols.wireguard.awg`, `protocols.wireguard.ciphers`, `app.clients` | `protocols.wireguard.endpoint` |
| `routing.group.probe` | `routing.group.enabled` |
| `routing.rules.metadata`, `routing.rules.ip`, `routing.rules.domain`, `routing.rules.dns`, `routing.rules.port`, `routing.rules.process`, `routing.rules.network`, `routing.rules.neighbor`, `routing.rule-sets.inline`, `routing.rule-sets.local`, `routing.rule-sets.remote`, `routing.rule-sets.binary`, `routing.rule-sets.dat`, `dns.enabled` | `routing.router` |
| `dns.udp`, `dns.tcp`, `dns.tls`, `dns.https`, `dns.quic`, `dns.h3`, `dns.local`, `dns.mdns`, `dns.hosts`, `dns.fakeip`, `app.adblock` | `dns.enabled` |
| `app.dashboard` | `app.api` |

## Build in your fork

1. Fork [the repository](https://github.com/janeblower/ours) on GitHub.
2. Open the **Actions** tab of the fork and enable workflows: GitHub keeps them off in a new fork.
3. Replace `build.toml` in the fork with yours and commit it to the default branch.
4. **Actions** → **Release** → **Run workflow**.
5. When the run finishes, the binaries are in the fork's **Releases**.

| File | For |
|---|---|
| `ours-x86_64-linux` | Servers and PCs |
| `ours-x86_64-linux-upx` | The same, packed with UPX for small disks |
| `ours-aarch64-linux` | ARM routers, Raspberry Pi, ARM servers |
| `ours-aarch64-linux-upx` | Routers with little flash |
| `SHA256SUMS` | Checksums of the files above |

A UPX binary takes about a third of the flash but unpacks into RAM on every start: use it when
flash is what you are short of.

```sh
sha256sum -c --ignore-missing SHA256SUMS
install -m 755 ours-aarch64-linux /usr/bin/ours
ours version
```

## Build on your machine

With the toolchain from [Install](install.md#requirements), `dist/build.py` turns a profile into
Cargo features and runs the build:

```sh
cp build.toml router.toml   # set what you don't need to false
python3 dist/build.py --config router.toml --target x86_64-unknown-linux-musl
python3 dist/build.py --config router.toml --print   # only the feature list
```

How keys map to features and what every feature enables: [Building the binary](../architecture/build.md).
