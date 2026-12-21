#!/usr/bin/env python3
"""Check each binary feature and each default-minus-one combination.

Use through tests/run.py so compiler output is kept in the shared check log.
Workspace tests are separate: Cargo unifies features across workspace members.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tomllib


# Crates whose single features do not build alone, with the reason.
KNOWN_FAILURES = {}


def check_crates():
    metadata = json.loads(subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"],
        check=True, capture_output=True, text=True,
    ).stdout)
    crates = sorted(
        package["name"] for package in metadata["packages"]
        if package["features"] and package["name"] != "ours" and package["name"] not in KNOWN_FAILURES
    )
    for crate in crates:
        result = subprocess.run(
            ["cargo", "hack", "check", "-p", crate, "--each-feature"], check=False,
        )
        if result.returncode:
            print(f"FAIL {crate}", flush=True)
            return result.returncode
    print(f"PASS each feature of {len(crates)} crates", flush=True)
    return 0


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clippy", action="store_true", help="deny warnings in every combination")
    parser.add_argument("--crates", action="store_true", help="check each feature of every other crate with features")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    os.chdir(root)
    if args.crates:
        return check_crates()
    manifest = tomllib.loads((root / "app/ours/Cargo.toml").read_text())
    command = "clippy" if args.clippy else "check"
    suffix = ["--", "-D", "warnings"] if args.clippy else []
    each = ["cargo", "hack", command, "-p", "ours", "--each-feature", *suffix]
    result = subprocess.run(each, check=False)
    if result.returncode:
        return result.returncode
    tree = subprocess.run(["cargo", "tree", "-p", "ours", "--no-default-features", "-e", "normal", "--prefix", "none", "--format", "{p}"], check=True, capture_output=True, text=True)
    packages = {line.split()[0] for line in tree.stdout.splitlines() if line.strip()}
    forbidden = packages & {"rustls", "ring", "quinn", "h3", "h3-quinn", "tokio-rustls", "ours-mod-dns", "ours-mod-router", "ours-mod-group", "ours-srs"}
    if forbidden:
        print(f"FAIL minimal build pulls omitted implementations: {sorted(forbidden)}", flush=True)
        return 1
    defaults = manifest["features"]["default"]
    for omitted in defaults:
        features = ",".join(feature for feature in defaults if feature != omitted)
        result = subprocess.run(
            ["cargo", command, "--quiet", "-p", "ours", "--no-default-features", "--features", features, *suffix],
            check=False,
        )
        if result.returncode:
            print(f"FAIL default minus {omitted}", flush=True)
            return result.returncode
    print(f"PASS each-feature and {len(defaults)} default-minus-one combinations", flush=True)
    return 0


def main():
    # Check-only artifacts of every feature set are large and useless afterwards, so they live
    # in a scratch target that is always removed. guard-rustc allows only subdirs of target/.
    root = Path(__file__).resolve().parents[1]
    scratch = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")) / "features-tmp"
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    os.environ["CARGO_TARGET_DIR"] = str(scratch)
    # As in CI: a warning in any combination fails it.
    os.environ["CARGO_BUILD_WARNINGS"] = "deny"
    try:
        return run()
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
