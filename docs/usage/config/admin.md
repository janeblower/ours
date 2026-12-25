English | [Русский](../../ru/usage/config/admin.md)

# `admin` — Admin API and dashboard

Where the [Admin API and dashboard](../dashboard.md) listen and who can log in to them. sing-box
does not have this section: it is an ours extension.

```yaml
admin:
  listen: 127.0.0.1:9090
  users:
    - username: admin
      password_hash: "$argon2id$v=19$m=19456,t=2,p=1$…"
    - username: prometheus
      password_hash: "$argon2id$v=19$m=19456,t=2,p=1$…"
      role: metrics
```

| Field | What it sets |
|---|---|
| `listen` | The Admin API address, as with `ours run --dashboard`: loopback `IP:port` only. The flag, if given, takes precedence. Without either, the Admin API is off |
| `users` | Who logs in with a name and password. Empty: log in with the random token printed at startup |

User fields:

| Field | What it sets |
|---|---|
| `username` | The name; without colons and control characters, not repeated |
| `password_hash` | An argon2id password hash in PHC format: `$argon2id$v=19$m=…,t=…,p=…$salt$hash`. Made by `ours generate password-hash` ([CLI](../cli.md#generate)) |
| `role` | `admin` (default) — the dashboard and the whole API; `metrics` — only `GET /api/v1/metrics` |

Checks at load time, with the location:

- a `password` field is an error: the password is not stored in the configuration, only the hash;
- a hash that is not argon2id (`$2b$…`, `$argon2i$…`, plain text), or a version other than `v=19`,
  is an error;
- `m` below 19456 KiB or `t` below 2 is a "too weak" error with the minimum values (the OWASP
  recommendation; `ours generate password-hash` makes such a hash);
- a non-local `listen` is an error with advice about `ssh -L`.

`check --view` replaces `password_hash` with `REDACTED`, like the other secrets.

## Reload

New `users` apply immediately on `SIGHUP`, `--watch` and applying from the dashboard; remembered
password checks are forgotten, and the sessions of a user whose record is gone or changed (the
password, the role) are no longer taken. The others go on. A new `listen` applies too: the process
listens on the new address instead of the old one, with the same token and sessions. Turning the Admin API on or off as a whole takes a restart; the reload writes a
warning about it. The section does not affect the proxy components: a reload because of it
rebuilds nothing.

A mistake here can lock you out. The dashboard shows a changed sign-in before it is applied, and an
apply can be put on trial: without a confirmation the process brings the previous address and users
back by itself ([Applying on trial](../dashboard.md#applying-on-trial)).

## The copy of the file

Saving from the dashboard first copies the previous text to `<file>.bak` next to the configuration,
with the mode and, where allowed, the owner of the configuration itself. Only one copy is kept. It
holds the keys of the clients removed since: delete it, or save twice, if they must not stay on
disk.
