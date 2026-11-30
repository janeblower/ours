English | [Русский](../../ru/usage/config/certificate.md)

# `certificate` — root certificates

The store of trusted root certificates that TLS clients (outbounds, DoT/DoH, group probes,
downloads of rule-sets and subscriptions) verify servers against.

```yaml
certificate:
  store: mozilla
  certificate_path:
    - corp-ca.pem
```

| Field | Meaning |
|---|---|
| `store` | The base set: `system` (default) — the system store; `mozilla` — the built-in Mozilla set; `chrome` — the built-in Chrome set; `none` — empty |
| `certificate` | Additional PEM certificates right in the configuration (a string or a list) |
| `certificate_path` | PEM files with additional certificates |
| `certificate_directory_path` | Directories with PEM files |

Additional certificates are added to the base set. Without the section the system store is used.
Files and directories are reread when they change.

A particular connection's own verification settings (`insecure`, `certificate`, key pinning) are
set in the [tls](../blocks/tls.md) block.
