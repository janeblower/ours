English | [Русский](../../ru/architecture/differences/README.md)

# Differences from sing-box and Xray

A working list for developers: what of sing-box 1.14.x (the reference is the `v1.14.4` tag of
[SagerNet/sing-box](https://github.com/SagerNet/sing-box)) and Xray
([XTLS/Xray-core](https://github.com/XTLS/Xray-core)) we have not implemented, implemented partially or differently. Items from sing-box 1.15 (still alpha) and
recent Xray releases are marked with the version; the list is checked against sing-box v1.15.0-alpha.13 and Xray v26.11.9.
The goal is to close everything in time, except what is marked as junk. The user
documentation is in [`docs/usage`](../../usage/README.md), a summary for users —
[Limitations and differences](../../usage/limitations.md); here only what is needed to
choose the next piece of work.

## How to read the tables

| Column | What is in it |
|---|---|
| What | A field, type or function of the reference |
| Status | **no** — refused at load or build time; **partial** — does not work fully; **silent** — accepted and ignored; **different** — done differently, deliberately or by necessity |
| Where | The file and, if it matters, the function with the refusal or the omission (paths from the repository root) |
| Verdict | **do** — unfinished; **junk** — outdated or meaningless for us, with the reason; **platform** — not Linux |

Refusals are worded uniformly in the code, which makes them easy to search for:
`not implemented yet` (will be), `is not supported` (not planned or impossible),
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
- [Other](other.md) — top-level sections, services, endpoints, experimental, CLI, NTP, cache,
  code design debts.

## How to maintain it

- A new refusal in the code — a row in the corresponding file here.
- An item is closed — delete the row, do not mark it "done".
- The source of truth is the code: the tables are built from refusal messages
  (`grep -rn "not implemented yet\|is not supported" modules crates`) and by comparing the option fields with the
  reference's `option/*.go`.
