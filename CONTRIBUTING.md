# Contributing

Issues and pull requests can be written in English or Russian. Code, comments and commit
messages are in English; the documentation is in English in `docs/` and in Russian in `docs/ru/`,
and a change to one goes with the same change to the other.

Security problems go privately, not into public issues: see [SECURITY.md](SECURITY.md).

## Reporting a bug

Use the bug report form. It asks for what is needed to reproduce:

- `ours version` — the version, commit and the features of the build;
- the configuration without secrets: `ours check -c config.yaml --view` prints it with passwords,
  UUIDs, keys, header values and subscription URL paths replaced by `REDACTED` (transport paths
  stay, look them over);
- the log around the failure, at `log.level: debug` if it is short. Look through it before
  posting: it names the addresses and domains you visited.

What the other side runs matters as well: ours, sing-box or Xray, and its version.

## Building and checking

What to install and how to run the tests from a fresh clone, including what needs root, kernel
modules or Docker: [Running the tests](docs/architecture/testing/first-run.md). Before a pull
request, the checks that CI runs and a change most often fails:

```sh
cargo fmt --all -- --check
python3 tests/run.py -- cargo test --workspace
python3 tests/run.py -- cargo clippy --workspace --all-targets -- -D warnings
python3 tests/run.py -- python3 tests/features.py --crates
python3 -m unittest discover -s tests -p 'test_*.py'
python3 tests/layers.py
python3 tests/tracked.py
```

The dashboard in `app/ui/web` is built by cargo itself, with [Bun](https://bun.sh). It is written in
TypeScript; after a change there, run in that directory:

```sh
bun --bun run check     # the types (tsrs), oxlint and the format (oxfmt)
bun --bun run format    # rewrites the files in that format
```

CI also checks dependencies (`cargo deny`), the musl, aarch64 and PowerPC builds, replays the fuzz
targets and runs the netns scenarios; the full list is in
[Checks](docs/architecture/testing.md#ci).

The end-to-end scenarios a change touches, against ours and against sing-box:

```sh
tests/e2e/run.sh <scenario>
PROXY=sing-box tests/e2e/run.sh <scenario>
```

A scenario that fails on sing-box tests the wrong thing: sing-box is the reference for
compatibility (protocols, configuration), not for behaviour. Where ours deliberately differs, the
difference is described in [docs/architecture/differences](docs/architecture/differences/README.md)
and checked by a scenario of its own.

A new dependency has to pass `cargo deny check` (see `deny.toml`).

Code is formatted with `rustfmt` at its defaults (`cargo fmt --all`). The commit that formatted
the whole tree is listed in `.git-blame-ignore-revs`; `git config blame.ignoreRevsFile
.git-blame-ignore-revs` makes `git blame` look through it.

## Changes

- One change per pull request; a fix comes with a test that fails without it.
- Code that parses input from the network gets tests with malformed input, and a fuzz target
  where it can have one, see [Testing](docs/architecture/testing.md).
- Comments say why, not what: an invariant that is not obvious, a workaround with its reason, a
  reference to a specification.
- Follow the formatting of the code around the change.
- User-visible changes get a line under "Unreleased" in [CHANGELOG.md](CHANGELOG.md); a change to
  the configuration format also gets a note in
  [docs/usage/migration.md](docs/usage/migration.md). The release commit renames "Unreleased"
  to the version and date.

## Commit messages

The style of the WireGuard projects: `<subsystem>: <what is done>`, in the imperative, with a
subject of at most 50 characters, for example `tls13: send no record_size_limit a browser lacks`.
A body, when the reason is not obvious from the diff, says why in a few lines.

## License

ours is GPL-3.0-or-later. By sending a contribution you agree that it is distributed under that
license. Code ported from another project keeps its authors and license: add them to
[NOTICE](NOTICE) and the license text to [LICENSES](LICENSES).

## Conduct

Be civil and stay on the subject. Personal attacks, harassment and discrimination are not
tolerated; the maintainers remove such messages and may block their authors.
