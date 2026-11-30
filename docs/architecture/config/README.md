English | [Русский](../../ru/architecture/config/README.md)

# Configuration

How YAML text turns into `ours_api::config::Config` — the value the kernel gets
(`ours_kernel::Instance::new`, `Instance::reload`). The section syntax for users is described in
[docs/usage/config](../../usage/config/README.md); here — the mechanism.

## Overview

```
.yaml file ─► ours_yaml::parse ─► ours_json::Node (a tree with spans)
                                   │
                                   ▼
          ours_native_config::load_with(text, &Decoders)      crates/native-config
            ├─ envelope: names, defaults, final, order         (the loader)
            ├─ section     ─► Decoders::decode_section ─► module (Provide::Section)
            ├─ entity      ─► Decoders::decode_protocol ─► module (Provide::Inbound/Outbound)
            ├─ block       ─► Decoders::decode / decode_side ─► module (Provide::Block)
            ├─ source      ─► Decoders::expand ─► module (Provide::Source) ─► new entities
            └─ checks      ─► Decoders::check(&dyn View) (Provide::Check)
                                   │
                                   ▼
          Loaded { config: Config, origins, warnings } ─► kernel: graph, plan, build
```

The loader does not know the formats of protocols, transports, rules and DNS: it parses the document's
envelope, hands nodes to modules and collects their answers (`Decoded`) into a `Config`. `Decoders` is
the table of module decoders of a particular build; the kernel builds it (`Modules::decoders`).

## Contents

The loading path:

- [Loading](loading.md) — where the text comes from (`-c`, `-C`, `-D`), the order of the `lower` steps,
  reloading for the sake of subscriptions.
- [Document envelope](envelope.md) — the top level, what the loader and the kernel read themselves.
- [Sections](sections.md) — `Provide::Section`, `route.<key>`, "not built in".
- [Entities](entities.md) — inbounds, outbounds, groups, rule_sets: name, type, blocks,
  `outbounds.defaults`.
- [Blocks and variants](blocks.md) — `tls`, `dial`, `mux`, `transport`, `reload`; points,
  `Provide::Block`, `Provide::Blocks`.
- [Nesting and shared blocks](nesting.md) — the rules of form: a dependent field one level down, the kind is
  a key, shared blocks depend on the side but not on the protocol.

Contract and codec:

- [`ours_api::config` types](contract-types.md) — `Decoded`, `Given`, `Part`, `Blocks`,
  `Config`, `Decoders`, `Scope`, `View`, `Entity`.
- [Codec](codec.md) — `libs/codec`, `libs/codec-derive`: `Decode`/`Encode`/`References`,
  `Cx`, `Fields`.
- [YAML and JSON](yaml-json.md) — `libs/yaml`, `libs/json`: a tree with spans, YAML restrictions.

Links between the parts:

- [Names and references](references.md) — the namespace, group member patterns, cycles,
  `RefKind`/`References`.
- [Rules](rules.md) — `route.rules`, `dns.rules`, `match`/`do`/`to`, the `conditions` point,
  `Written`/`flat`, rule-sets.
- [The `dns` section](dns.md) — what the DNS module gives to other parts: resolvers, listeners.
- [Subscriptions](subscriptions.md) — `Provide::Source`, namespaces, vanished groups.

The result:

- [Canonical form and reload](canonical.md) — `canonical`, `cold`, parts, the fingerprint,
  the `ours_config::defaults` defaults.
- [JSON Schema](schema.md) — `Provide::Schema`, `ours_config::schema`, `json_schema`, the
  `schema` command.
- [Errors and warnings](errors.md) — `line:column` positions, `located`, `first`,
  warnings.
- [Dashboard view](runtime-view.md) — `runtime`, `objects`, `Origin`, text editing,
  `check --view`.

## Related sections

- [Module contract](../contract/README.md) — `Module`, `Provide`, points and extensions in full.
- [Kernel](../kernel/README.md) — what the kernel does with `Config`: the graph, the plan, reload.
- [Modules](../modules/README.md) — what each module decodes.
