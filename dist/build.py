#!/usr/bin/env python3
"""Build ours with the features a build profile (build.toml) turns on.

    python3 dist/build.py [--config FILE] [--print] [cargo build arguments...]

Runs `cargo build -p ours --release --no-default-features --features ...`; arguments it does not
know go to cargo (`--target`, `--profile dist`). `--print` prints the feature list instead, for
`dist/third-party-licenses.py` or a cargo command of your own.
"""
import argparse
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# The prefix the features of a table's keys have, where it is not the table's own name and a dash.
PREFIX = {"transports": "transport-", "rules": "rule-", "rule-sets": "rule-set-", "subscriptions": "sub-"}
ALIASES = {("tls", "ktls"): "unstable-ktls", ("shadowsocks", "v2ray-plugin"): "ss-v2ray-plugin"}


def features_of_manifest():
    manifest = tomllib.loads((ROOT / "app/ours/Cargo.toml").read_text())
    return set(manifest["features"])


def resolve(profile, known):
    """The features a profile turns on; a key that names no feature is an error."""
    allocator = profile.pop("allocator", {}).get("kind", "system")
    if allocator not in ("jemalloc", "mimalloc", "system"):
        raise ValueError(f"allocator.kind: {allocator!r} is not jemalloc, mimalloc or system")
    features = set() if allocator == "system" else {allocator}

    def walk(table, path):
        for key, value in table.items():
            if isinstance(value, dict):
                walk(value, path + [key])
                continue
            name = ".".join(path + [key])
            if not isinstance(value, bool):
                raise ValueError(f"{name}: expected true or false")
            if value:
                features.add(feature(path, key, name))

    def feature(path, key, name):
        parent = path[-1] if path else ""
        if key in ("enabled", "endpoint"):
            candidates = [parent]
        elif key in ("inbound", "outbound"):
            candidates = [f"{parent}-{key}", parent]
        else:
            candidates = [ALIASES.get((parent, key)), PREFIX.get(parent, f"{parent}-") + key, key]
        for candidate in candidates:
            if candidate in known:
                return candidate
        raise ValueError(f"{name}: no such feature")

    walk(profile, [])
    return sorted(features)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", type=Path, default=ROOT / "build.toml")
    parser.add_argument("--print", action="store_true", help="print the features and exit")
    args, cargo = parser.parse_known_args()
    try:
        features = resolve(tomllib.loads(args.config.read_text()), features_of_manifest())
    except (OSError, tomllib.TOMLDecodeError, ValueError) as error:
        sys.exit(f"{args.config}: {error}")
    joined = ",".join(features)
    if args.print:
        print(joined)
        return 0
    profile = [] if any(arg.startswith("--profile") for arg in cargo) else ["--release"]
    command = ["cargo", "build", "-p", "ours", *profile, "--no-default-features", "--features", joined, *cargo]
    print(" ".join(command), file=sys.stderr, flush=True)
    return subprocess.run(command, cwd=ROOT, check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
