English | [Русский](../../ru/architecture/testing/lean.md)

# Proofs of the replay windows

`formal/lean/` holds [Lean 4](https://lean-lang.org) proofs about two pieces of code: the window that keeps a
recorded WireGuard packet from being taken twice, and the one that does the same for Shadowsocks 2022 datagrams.
What they answer depends on the whole history of a session, which tests can only sample. The proofs cover every
history.

They are about the Rust itself and not about a model written by hand:
[Charon and Aeneas](https://github.com/AeneasVerif/aeneas) translate the file to Lean, and the theorems are about
the translation.

| Rust | Called from | Translation |
|---|---|---|
| `libs/wireguard/src/replay.rs` | `Keypair::accept`, for the data path in `modules/protocols/wireguard/src/io.rs` | `Generated/Replay.lean` |
| `modules/protocols/shadowsocks/src/window.rs` | `open_2022` (server) and `open_server_2022` (client) in `src/udp.rs` | `Generated/Window.lean` |

## What is proved

`Spec.lean` is the file to read, 60 lines. For any list of `u64` counters in any order, a new window:

- takes a counter if and only if it was not taken before, no taken counter is more than 8128 ahead of it, and, for
  WireGuard, it is below `RejectAfterMessages`. So nothing is taken twice, and nothing that is due is refused,
  however far the window jumps;
- never panics, overflows or indexes outside the ring.

The theorems ask nothing of the caller about the counters. For Shadowsocks the order of calls is a part of the
statement: an id is checked, and added only when it is new; the client may also drop a packet between the two,
when its header is bad. A client that meets a new server session adds the first id unchecked: to an empty window
every id is new, so the check would have changed nothing.

## What is assumed

- Charon, Aeneas and Aeneas's models of the few functions of `std` in use are right, and so is Lean. mathlib comes
  prebuilt from its own cache.
- The compiler of the release does what the nightly Charon reads the code with does.
- `Spec.wireguard` and `Spec.shadowsocks` call the window as the Rust callers do. That was compared by eye.

## What is not covered

- The callers: the locks around the windows, that a counter is judged only after its packet was authenticated,
  choosing the session, and the client's switch between two server sessions.
- `src/replay.rs` of Shadowsocks (the salts of TCP), and everything else in ours. The tests and the fuzz targets of
  the windows stay.

## Layout

| Path in `formal/lean/` | What |
|---|---|
| `Spec.lean` | the specification and the statements, for people |
| `Generated/` | the translation; written by `translate.sh`, never by hand |
| `Proofs/` | the proofs: `Ring.lean` for what both windows share, `Replay.lean`, `Window.lean` |
| `Check.lean` | the two theorems and the axioms each may rest on: Lean's own three. `sorry`, `native_decide` or an axiom in the translation fails the build |
| `install.sh`, `lean-toolchain`, `lakefile.toml`, `lake-manifest.json` | the pinned tools and libraries |

## Running

On x86-64 Linux, with `rustup`; about 14 GB of disk. From the repository root:

```sh
formal/lean/install.sh ~/lean-tools > /tmp/lean-path      # once; checks the downloads by SHA-256
export PATH="$(paste -sd: /tmp/lean-path):$PATH"
formal/lean/translate.sh                                  # Rust to Generated/
cd formal/lean
lake exe cache get                                        # once: the prebuilt mathlib
lake build --wfail
```

`.github/workflows/lean.yml` does the same for a change to `formal/lean/` or to either Rust file, and by hand. It
also fails when `Generated/` is not what `translate.sh` writes; the diff in its log is the patch to apply. No other
workflow depends on it.

## Changing the Rust

- Both files have to stand alone: `std` only, and nothing newer than the nightly named in Aeneas's
  `rust-toolchain`. Comments, tests and line numbers do not get into the translation.
- After a change run `translate.sh` and the build. The proofs follow the shape of the code, so a failure can mean a
  harmless rewrite as well as a bug. To tell them apart, run the case on the specification: in a scratch file that
  imports `Spec`, `#eval` both sides of the statement for a list of counters.
- For a new version of Aeneas change `rev` in `lakefile.toml`, `lean-toolchain` to its own, the two sums in
  `install.sh`, and run `lake update aeneas` and `translate.sh`.
