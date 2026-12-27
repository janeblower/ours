English | [Русский](../ru/architecture/testing.md)

# Checks

What verifies the correctness of ours, where it lives and how to run it. Details are in
[`testing/`](testing/); where to start on your machine — [Running the tests from scratch](testing/first-run.md).

| Level | Where | In detail |
|---|---|---|
| Shared runner: log in `/tmp`, short summary | `tests/run.py` | [runner](testing/runner.md) |
| Rust unit and integration tests | `src/`, `tests/` of every crate | [workspace](testing/workspace.md) |
| Clippy, layers, feature sets, MIPS build (MIPS by hand) | `tests/layers.py`, `tests/features.py` | [workspace](testing/workspace.md) |
| End-to-end scenarios in Docker against the reference | `tests/e2e/` | [e2e](testing/e2e.md) |
| On-the-wire compatibility with sing-box | `tests/interop/` | [interop](testing/interop.md) |
| Admin API and dashboard (Python and browser) | `tests/dashboard/` | [dashboard](testing/dashboard.md) |
| Measurements and the kernel compatibility matrix | `janeblower/benchlab` | [benchmarks](testing/benchmarks.md) |
| Dependencies: vulnerabilities (RustSec), licenses, duplicates, sources | `deny.toml`, `cargo deny check` | [below](#dependencies) |
| Fuzzing | a `fuzz/` crate next to the code it tests | [Libraries](libs/README.md), [dns](modules/dns.md), [mux](modules/mux.md) |
| Proofs of the replay windows (Lean 4) | `formal/lean/` | [lean](testing/lean.md) |
| Models of interleavings (TLA+) | `formal/tla/` | [tla](testing/tla.md) |
| CI | `.github/workflows/ci.yml` | [below](#ci) |

## Environment

- The toolchain is pinned in `rust-toolchain.toml` (1.101.0, Clippy, rustfmt, the
  `x86_64-unknown-linux-musl` target for E2E). The [MIPS check](testing/workspace.md#the-mips-build) is run by hand and requires nightly.
- `CARGO_TARGET_DIR` is optional: without it the build goes to `target/` in the repository root. If
  several working trees share one build directory, export it before any build: it
  determines which binary E2E mounts into the container and which binary the dashboard tests find
  (`OURS_BINARY` defaults to `$CARGO_TARGET_DIR/debug/ours`, without the variable —
  `target/debug/ours`).
- Socket, netns and kTLS tests require privileges and kernel modules:
  `sudo modprobe -a nft_tproxy nf_tproxy_ipv4 nf_tproxy_ipv6 nft_fib_inet tls` (the first four
  `tests/e2e/run.sh` loads itself; `tls` is needed by the `cargo test` kTLS tests, which are built only
  with `--features unstable-ktls`).

## Reference

The functional reference is sing-box **1.14.4** (the `ghcr.io/sagernet/sing-box:v1.14.4` image by
digest in `tests/e2e/Dockerfile`); VLESS extensions are checked against Xray. Behaviour that diverges
from the reference on purpose is described in [differences](differences/README.md) and checked
separately.

## Order

1. While working — the tests of the affected crate (`cargo test -p <crate> --test <target>`) and
   the E2E scenarios relevant to the task.
2. Once behaviour has settled — one final set: workspace tests, Clippy with `-D warnings`,
   `tests/layers.py`, `tests/features.py`, the MIPS check; the E2E scenarios on `ours` and on the reference.
3. A change to documentation only needs no build: run `npm ci && npm run build` in `docs/`, which
   fails on a dead link, and read the diff.

The full tool output goes to a log file, the terminal gets the result and the log path: that is what
the [runner](testing/runner.md) is for.

## Dependencies

`deny.toml` in the root is the policy for [cargo-deny](https://github.com/EmbarkStudios/cargo-deny):
known vulnerabilities, unmaintained and yanked versions from the RustSec database are errors;
licenses — only from the allowed list (GPL-3.0-or-later is ours, the rest are compatible
permissive ones); duplicate versions are a warning; sources — crates.io and the quinn fork.
Exceptions are recorded in `deny.toml` with the reason next to them.

```sh
cargo install cargo-deny --locked
cargo deny check
```

The vulnerability database changes without commits to the repository, so this check is worth running on
a schedule, not only on changes. A new dependency under a license not on the list is a reason to
decide whether it is compatible with the GPL and to add it to `allow`; the license texts for a release are collected by
`dist/third-party-licenses.py`.

## CI

`.github/workflows/ci.yml` runs on pushes to `master`, on `v*` release tags, on pull requests and manually
(`workflow_dispatch`). It checks formatting, builds the workspace, runs `cargo test --workspace`, Clippy,
`tests/layers.py`, `tests/tracked.py`, the Python tests in `tests/` and the dashboard tests, each feature of
the crates (`tests/features.py --crates`) and, except on a pull request, the binary's feature sets
(`tests/features.py`), builds a static musl
binary, checks the build with the oldest supported Rust version (`rust-version`) and the aarch64 cross build,
runs the tests on big-endian 32-bit PowerPC under qemu,
checks dependencies against `deny.toml`, fuzzes, runs the netns scenarios (`tests/e2e/netns/*.sh`) and the
netns tests in a user namespace, the browser tests of the dashboard and E2E on `ours` and `sing-box`. A release
tag also runs `tests/interop` against sing-box and Xray.

A pull request and a push to `master` run only what the change reaches (`tests/affected.py`, the `changes` job;
a push counts from the last `master` run that passed):

| Changed | What runs |
|---|---|
| Texts, the docs site | formatting and the Python tests of `tests/` |
| `docs/usage`, the READMEs, `examples/` | the same and the tests of the examples (`app/ours/tests/docs.rs`) |
| `app/ui/web`, `tests/dashboard` | the same quick checks, the dashboard's build, its tests and those of `ours-ui` |
| Anything else | everything; E2E only if the change can reach the binary or the scenarios |

The `e2e` label on a pull request adds E2E; a tag and a manual run take everything. A new path runs everything
until it is listed in `tests/affected.py`.

A pull request or a push to `master` does not fuzz: a short run finds next to nothing that a campaign of
hours did not. It runs each target of the fuzz crates whose code or workspace dependencies the change touches
(`tests/fuzz_affected.py`) once over its saved inputs, the past failures (`fuzz/regressions/`) and the
campaigns' minimized corpora (`fuzz/seeds/`), which also keeps the targets building. A change to
`Cargo.lock`, the root `Cargo.toml`, the toolchain, CI or the fuzz scripts, and a manual run, take every
fuzz crate. Finding bugs is the campaigns' job: `.github/workflows/fuzz.yml` fuzzes every target for ten
minutes each week, in twenty shards of equally many targets, starting from the corpus the previous runs left (the `fuzz-corpus-*`
artifacts, kept 30 days; `tests/fuzz_corpus.sh` takes the newest one of each fuzz crate, regular
files only). A target that fails does not stop its shard: the job fails at the end and lists every
failed target with the input it kept, in the log and in the run's summary (`tests/fuzz_run.sh`). A release tag replays every target and then fuzzes each for 60 seconds from the last campaign's corpus. The nightly is pinned
(`FUZZ_TOOLCHAIN`) so that the cache of sanitized third-party dependencies, saved once per `Cargo.lock` by a
`master` run that built every fuzz crate, stays valid.

`.github/workflows/coverage.yml` measures the line coverage of `cargo test --workspace` with `cargo llvm-cov`
on a push to `master` that changes the code, and by hand. The percentage goes to `coverage.json` in the
`badges` branch, from which the README badge is drawn. Fuzzing, the netns and the end-to-end scenarios are not
counted, and no threshold is enforced.

The same workflow counts the functions with unsafe code (`tests/unsafe_functions.py`) into `unsafe.json` of
that branch. A function counts when it is declared `unsafe` or holds an `unsafe` block. Only the workspace's
own code of the binary is taken: no tests, fuzz targets, examples or build scripts, not `app/allocs` and
`crates/testkit`, and not the dependencies, which have unsafe code of their own.

`binary size` (`tests/size.py`) runs on pull requests and by hand. It builds the full and the router profile
and fails when one is larger than `tests/size.toml` by more than 3 % (full) or 2 % (router), 16 KiB at least;
a shrink is only reported. The check is not required and does not block a merge: explain the growth in the
description of the pull request and update the snapshot with `python3 tests/size.py --update` or from the
job's summary, which has the table, the new contents of the file and the size by crate.

`dependencies (cargo deny)` checks advisories on pushes, tags and pull requests that change `Cargo.lock`;
`deny.yml` checks them weekly, along with a build on the newest stable Rust. While `rust-version` is the pinned
toolchain, the `oldest supported Rust` job builds nothing. The `e2e` label added to a pull request later runs
`e2e.yml` alone.
