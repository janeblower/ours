#!/usr/bin/env python3
"""Check the size of the dist binaries against tests/size.toml.

    python3 tests/size.py [--target TRIPLE] [--update]

Builds the full profile (build.toml) and the router one (tests/size-router.toml) with
dist/build.py. Growth past the tolerance fails, for a person to look at; a shrink past it is only
reported. --update rewrites the snapshot. Sizes only repeat with the toolchain of
rust-toolchain.toml and the target the snapshot was made for.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / "tests/size.toml"
PROFILES = {"full": ROOT / "build.toml", "router": ROOT / "tests/size-router.toml"}
# The larger of the two: the percent of a small binary is less than one commit's noise.
TOLERANCE_PERCENT = {"full": 3, "router": 2}
TOLERANCE_BYTES = 16 * 1024
EXPLANATION = """\
This check is not required and does not block the merge. Growth past the tolerance needs its reason
in the description of the pull request: what grew and what it gives. Then update the snapshot with
`python3 tests/size.py --update`, or put this into `tests/size.toml`:
"""


def target_dir():
    metadata = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout
    return Path(json.loads(metadata)["target_directory"])


def build(profile, target):
    command = [sys.executable, "dist/build.py", "--config", str(profile), "--profile", "dist", "--target", target]
    binary = target_dir() / target / "dist" / "ours"
    # A failed build must not leave the binary of another profile behind.
    binary.unlink(missing_ok=True)
    subprocess.run(command, cwd=ROOT, check=True)
    return binary.stat().st_size


def tolerance(name, expected):
    return max(expected * TOLERANCE_PERCENT[name] // 100, TOLERANCE_BYTES)


def compare(expected, actual):
    """The profiles that fail and the ones that shrank past the tolerance, as messages."""
    problems, shrunk = [], []
    for name, size in actual.items():
        want = expected.get(name)
        if want is None:
            problems.append(f"{name}: not in the snapshot")
        elif size - want > tolerance(name, want):
            problems.append(f"{name}: grew past the tolerance")
        elif want - size > tolerance(name, want):
            shrunk.append(f"{name}: shrank past the tolerance, --update records the gain")
    return problems, shrunk


def table(expected, actual):
    lines = ["| profile | was | now | growth | tolerance |", "|---|--:|--:|--:|--:|"]
    for name, size in actual.items():
        want = expected.get(name)
        if want is None:
            lines.append(f"| {name} | - | {size} | - | - |")
        else:
            growth = f"{size - want:+} ({(size - want) / want:+.2%})"
            lines.append(f"| {name} | {want} | {size} | {growth} | {tolerance(name, want)} |")
    return "\n".join(lines) + "\n"


def snapshot_text(sizes, target):
    lines = [f"# Written by `python3 tests/size.py --update` for {target}.", f'target = "{target}"']
    lines += [f"{name} = {sizes[name]}" for name in PROFILES]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target", default="x86_64-unknown-linux-musl")
    parser.add_argument("--update", action="store_true", help="rewrite tests/size.toml")
    args = parser.parse_args()
    # The full build goes last, so that target/<target>/dist/ours is the one that ships.
    sizes = {name: build(PROFILES[name], args.target) for name in ("router", "full")}
    updated = snapshot_text(sizes, args.target)
    if args.update:
        print(updated)
        SNAPSHOT.write_text(updated)
        return 0
    snapshot = tomllib.loads(SNAPSHOT.read_text())
    if snapshot["target"] != args.target:
        sys.exit(f"{SNAPSHOT.name} is for {snapshot['target']}, not {args.target}")
    problems, shrunk = compare(snapshot, sizes)
    report = "\n".join(["### Binary size\n", table(snapshot, sizes), *(f"- {line}" for line in problems + shrunk)])
    if problems:
        report += f"\n\n{EXPLANATION}\n```toml\n{updated}```"
    print(report)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as file:
            print(report, file=file)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
