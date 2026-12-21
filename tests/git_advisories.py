#!/usr/bin/env python3
"""Check the crates Cargo.lock takes from git against the RustSec advisories.

    python3 tests/git_advisories.py

cargo-deny matches advisories to crates.io crates only and passes a git source in silence: the
quinn fork in [patch.crates-io] would never show one. The fork keeps upstream's versions, so a
scratch crate that depends on the same versions from crates.io is checked in its place.
"""
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def git_packages(lock):
    """(name, version) of every package of a Cargo.lock that comes from git."""
    return sorted({(package["name"], package["version"]) for package in lock["package"]
                   if package.get("source", "").startswith("git+")})


def manifest(packages):
    lines = ['[package]', 'name = "git-advisories"', 'version = "0.0.0"', 'edition = "2021"',
             'publish = false', '', '[lib]', 'path = "lib.rs"', '', '[dependencies]']
    for index, (name, version) in enumerate(packages):
        lines.append(f'dep{index} = {{ package = "{name}", version = "={version}" }}')
    return "\n".join(lines) + "\n"


def main():
    packages = git_packages(tomllib.loads((ROOT / "Cargo.lock").read_text()))
    if not packages:
        return 0
    print("in place of git:", ", ".join(f"{name} {version}" for name, version in packages), flush=True)
    with tempfile.TemporaryDirectory() as scratch:
        Path(scratch, "Cargo.toml").write_text(manifest(packages))
        Path(scratch, "lib.rs").write_text("")
        subprocess.run(["cargo", "generate-lockfile", "--quiet"], cwd=scratch, check=True)
        return subprocess.run([
            "cargo", "deny", "--manifest-path", str(Path(scratch, "Cargo.toml")),
            "--config", str(ROOT / "deny.toml"), "check", "advisories",
        ]).returncode


if __name__ == "__main__":
    sys.exit(main())
