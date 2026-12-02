English | [Русский](../../ru/architecture/differences/README.md)

# Differences from sing-box and Xray

What sing-box 1.14.x (the `v1.14.4` tag of [SagerNet/sing-box](https://github.com/SagerNet/sing-box))
and Xray ([XTLS/Xray-core](https://github.com/XTLS/Xray-core)) have that ours does not implement,
implements partially or does differently. Items from sing-box 1.15 (alpha) and recent Xray releases
carry the version. The lists are checked against sing-box v1.15.0-alpha.13 and Xray v26.11.9.
A summary for users is [Limitations and differences](../../usage/limitations.md); the user
documentation is in [`docs/usage`](../../usage/README.md).

## How to read the tables

| Column | What is in it |
|---|---|
| What | A field, type or function of the reference |
| Status | **no** — refused at load or build time; **partial** — does not work fully; **silent** — accepted and ignored, at most with a warning; **different** — done differently, deliberately or by necessity; **present** — works as in the reference; **beyond the reference** — the reference does not have it |
| Where | The file and, if it matters, the function with the refusal or the omission (paths from the repository root) |
| Verdict | **missing** — not done yet; **rarely needed** — not done, and seldom asked for; **junk** — outdated or meaningless for us, with the reason; **platform** — not Linux; **—** — nothing to do, the reason in parentheses (**— (design)** — see [design](design.md)) |

Refusals are worded uniformly in the code, which makes them easy to search for:
`not implemented yet` (a gap), `is not supported` (not planned or impossible),
`is not built in (feature …)` (turned off in the build, not a difference).

## Areas

- [Deliberate design differences](design.md) — YAML, groups through `rank`, the modular build and so on.
- [Configuration format](config-format.md) — what of the sing-box notation is not accepted or is accepted
  differently; silently accepted fields.
- [Protocols](protocols.md) — inbounds and outbounds, missing types and fields.
- [Transports](transports.md) — V2Ray transports, XHTTP, mux.
- [TLS](tls.md) — ECH, ACME, uTLS, REALITY, kTLS.
- [Routing and rules](routing.md) — conditions, actions, rule-sets, `route`.
- [DNS](dns.md) — servers, actions, response conditions.
- [Adblock and AdGuard Home](adblock.md) — modifiers, responses, clients, statistics.
- [Groups](groups.md) — selector/urltest versus `rank`.
- [Subscriptions](subscriptions.md) — what is not imported from links, Clash and Xray JSON.
- [Other](other.md) — top-level sections, services, endpoints, experimental, CLI, NTP, cache.

## How to maintain it

- A new refusal in the code — a row in the corresponding file here.
- An item is closed — delete the row, do not mark it "done".
- The source of truth is the code: the tables are built from refusal messages
  (`grep -rn "not implemented yet\|is not supported" modules crates`) and by comparing the option fields with the
  reference's `option/*.go`.
