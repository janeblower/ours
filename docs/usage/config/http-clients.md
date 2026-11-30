English | [Русский](../../ru/usage/config/http-clients.md)

# `http_clients` — HTTP clients

Named HTTP clients through which remote [rule-sets](rule-sets.md) are downloaded. They are needed
when a download needs its own headers, TLS settings or outbound.

```yaml
http_clients:
  lists:
    detour: proxy
    headers:
      User-Agent: my-router
    tls:
      utls:
        fingerprint: chrome

rule_sets:
  ads:
    remote:
      url: https://example.org/ads.srs
      http_client: lists

route:
  final:
    outbound: direct
  default_http_client: lists
```

The key is the client's name.

| Field | Meaning |
|---|---|
| `detour` | The outbound or group the requests go through. Without it, the outbound from `route.final` |
| `headers` | Headers of every request |
| `tls` | TLS settings for `https://`, the outbound [tls](../blocks/tls.md) block |
| `version` | The HTTP version: `1`, `2`, `3`. Currently requests always go over HTTP/1.1: `2` and `3` fall back to it |
| `disable_version_fallback` | Forbid the version fallback. With `version` 2 or 3 such a client does not load: HTTP/2 and HTTP/3 are not implemented yet |
| `engine` | Only `go` (default) |

Who uses a client:

- a rule-set with `http_client: <name>`;
- all remote rule-sets without a client of their own and without `via`, if `route` has
  `default_http_client: <name>`.

A client can also be described right in a rule-set: `http_client: {detour: proxy}`.

A client has no other connection parameters besides `detour` (interface, mark and so on) yet: a
configuration with them does not load.

[Subscriptions](subscriptions/README.md) are downloaded by their own client and do not use
`http_clients`.
