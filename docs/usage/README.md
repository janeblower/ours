English | [Русский](../ru/usage/README.md)

# Usage

## Running

- [Installation and first run](install.md) — building, kernel requirements, a minimal configuration, checking it.
- [First config](first-config.md) — a VLESS + REALITY server and its client.
- [Build your own](build.md) — a binary with only the protocols you need.
- [Ready configurations](examples/README.md) — a server on a VPS, a router, a client with a subscription.
- [Troubleshooting and FAQ](troubleshooting.md) — what to do if it does not start or does not connect.
- [Limitations and differences](limitations.md) — what is missing compared to sing-box and Xray.
- [Command line](cli.md) — every command and its flags.

## Configuration

- [Configuration](config/README.md) — how the file is laid out and every top-level section.
- [Migrating from sing-box and between format versions](migration.md) — how the format differs, what maps to what, the format version and renames.

## Protocols and transports

- [Protocols](protocols/README.md) — inbounds and outbounds: settings and behavior.
- [Transports](transports/README.md) — WebSocket, gRPC, HTTP, HTTPUpgrade, XHTTP.
- [Shared blocks](blocks/README.md) — `tls`, `dial`, `mux`, `listen` and other blocks of entities.

## Other

- [Dashboard and Admin API](dashboard.md)
