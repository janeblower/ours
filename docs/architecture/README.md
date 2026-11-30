English | [Русский](../ru/architecture/README.md)

# Architecture

The internals of ours: what the binary consists of, how modules describe themselves, how a
running instance is built from YAML and how it is reloaded.

## The big picture

- [Layers](layers.md) — `libs/`, `ours-api`, `ours-kernel`, `modules/`, `app/` and the dependency rules between them.
- [Data path](data-path.md) — from an accepted connection to an outgoing one.
- [Building the binary](build.md) — features, the module list, checks of what goes into a build.
- [Known architectural debt](debt.md) — where the design diverges from the description, why it is
  so for now and when to redo it.

## Kernel

- [Kernel](kernel/README.md) — the component graph, the plan, the instance, reload, units and services.

## Module contract

- [Contract](contract/README.md) — `Module`, `Provide`, points and extensions, services, `requires`.

## Configuration

- [Configuration](config/README.md) — the loader, sections, entities, blocks, references, checks, schema, errors.

## Modules

- [Modules](modules/README.md) — one file per module: what it opens and claims, what it requires, under which feature.

## Libraries and auxiliary crates

- [Libraries `libs/`](libs/README.md) — reusable parts with no knowledge of proxying.
- [Auxiliary crates `crates/`](crates/README.md) — neither modules nor libraries.

## Development

- [How to add](how-to/README.md) — a protocol, a transport, a rule condition, a section.
- [Checks](testing.md) — tests, layers, features, E2E, interop, benchmarks; where to start —
  [Running the tests from scratch](testing/first-run.md).

## Compatibility

- [Differences from sing-box and Xray](differences/README.md) — what is not done, done partially or differently.
