English | [Русский](../../ru/architecture/libs/metrics.md)

# ours-metrics

`libs/metrics` — counters of what the process served and their Prometheus text for the Admin
API's `metrics`.

## Design

- Each thread counts into a table of its own, which only it writes; `render` sums the tables
  under their locks for the moment of a scrape. Nothing is counted until `enable`.
- `add(key, name, value)` counts under one of the keys of the `METRICS` table (`inbound`,
  `outbound_up`, `user_down`, …), which also gives each its metric name, label and help. A debug
  build refuses a key the table lacks.
- `panicked` counts a panic, from the panic hook; `render(live)` writes the text with the number of
  live connections.

## Who uses it

`ours-mod-dispatch` (connections and bytes by inbound, outbound and user), `ours-runtime`
(refused connections), the binary (`enable`, panics) and `ours-ui` (`render`).

## Specifics

The table names proxy notions in a library: a metric a module adds changes `libs`. The tables are
per process, so two instances in one process add up (see [debt](../debt.md#more-state-per-process)).

## Tests

Unit tests in `src/lib.rs`.
