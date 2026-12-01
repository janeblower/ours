#!/usr/bin/env python3
"""Check the size of the dist binaries against tests/size.toml.

    python3 tests/size.py [--target TRIPLE] [--update]

Builds the full profile (build.toml) and the router one (tests/size-router.toml) with
dist/build.py. A size that moves more than the tolerance either way fails: growth is a regression
to look at, a shrink is a reason to record the gain. --update rewrites the snapshot. Sizes only
repeat with the toolchain of rust-toolchain.toml and the target the snapshot was made for.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / "tests/size.toml"
PROFILES = {"full": ROOT / "build.toml", "router": ROOT / "tests/size-router.toml"}
# The larger of the two: a percent of a router build is less than one commit's noise.
TOLERANCE_PERCENT = 1
TOLERANCE_BYTES = 16 * 1024


def target_dir():
    metadata = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout
    return Path(json.loads(metadata)["target_directory"])


def build(profile, target):
    command = [sys.executable, "dist/build.py", "--config", str(profile), "--profile", "dist", "--target", target]
    subprocess.run(command, cwd=ROOT, check=True)
    return (target_dir() / target / "dist" / "ours").stat().st_size


def tolerance(expected):
    return max(expected * TOLERANCE_PERCENT // 100, TOLERANCE_BYTES)


def compare(expected, actual):
    """The profiles whose size is out of tolerance, as messages."""
    problems = []
    for name, size in actual.items():
        want = expected.get(name)
        if want is None:
            problems.append(f"{name}: not in the snapshot")
        elif abs(size - want) > tolerance(want):
            problems.append(f"{name}: {want} -> {size} bytes ({size - want:+}), tolerance {tolerance(want)}")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", default="x86_64-unknown-linux-musl")
    parser.add_argument("--update", action="store_true", help="rewrite tests/size.toml")
    args = parser.parse_args()
    # The full build goes last, so that target/<target>/dist/ours is the one that ships.
    sizes = {name: build(PROFILES[name], args.target) for name in ("router", "full")}
    for name, size in sizes.items():
        print(f"{name}: {size} bytes ({size / 1024 / 1024:.2f} MiB)")
    if args.update:
        lines = [f"# Written by `python3 tests/size.py --update` for {args.target}.", f'target = "{args.target}"']
        lines += [f"{name} = {sizes[name]}" for name in PROFILES]
        SNAPSHOT.write_text("\n".join(lines) + "\n")
        return 0
    snapshot = tomllib.loads(SNAPSHOT.read_text())
    if snapshot["target"] != args.target:
        sys.exit(f"{SNAPSHOT.name} is for {snapshot['target']}, not {args.target}")
    problems = compare(snapshot, sizes)
    for problem in problems:
        print(f"size: {problem}", file=sys.stderr)
    if problems:
        print("If the change is intended: python3 tests/size.py --update", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
