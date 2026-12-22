#!/usr/bin/env python3
"""Write the license file that goes next to a release binary: ours' own LICENSE and NOTICE with
LICENSES/, then every third-party crate the binary links, with its license expression and the
license and notice files the crate ships.

    python3 dist/third-party-licenses.py [--target T] [-o FILE] [-- <cargo feature flags>]

The crates are those `ours` reaches by normal and build dependencies for the target, as
`cargo tree` resolves them; the feature flags after `--` are the ones the release is built
with. A crate that declares no license at all fails the run: it cannot be distributed."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
LICENSE_PREFIXES = ("license", "licence", "copying", "notice", "copyright", "unlicense")

MIT_TEXT = """Permission is hereby granted, free of charge, to any person obtaining a copy of this software
and associated documentation files (the "Software"), to deal in the Software without
restriction, including without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the
Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or
substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT
OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
"""

# Crates published without a license file whose text another crate of the same repository ships.
SIBLINGS = {"alloc-stdlib": "alloc-no-stdlib"}

# License files below a crate's root that cover code it builds into the binary: jemalloc itself,
# and the parts of ring that ring's LICENSE points to. A missing one fails the run, so an update
# that moves it is noticed.
NESTED = {
    "tikv-jemalloc-sys": ["jemalloc/COPYING"],
    "ring": ["third_party/fiat/LICENSE", "src/polyfill/once_cell/LICENSE-MIT",
             "src/polyfill/once_cell/LICENSE-APACHE"],
}

# Linked into every static build but not crates of Cargo.lock.
TOOLCHAIN = [
    ("Rust standard library", "https://github.com/rust-lang/rust",
     "Copyright (c) The Rust Project Contributors\nMIT OR Apache-2.0; libunwind: "
     "Apache-2.0 WITH LLVM-exception. The MIT and Apache-2.0 texts are among the crate "
     "licenses below."),
    ("musl libc (static builds for *-linux-musl)", "https://musl.libc.org",
     "Copyright (c) 2005-2020 Rich Felker, et al.\nMIT\n\n" + MIT_TEXT),
]


def metadata(target, cargo_args):
    command = ["cargo", "metadata", "--format-version", "1", "--locked",
               "--filter-platform", target, *cargo_args]
    return json.loads(subprocess.run(command, cwd=ROOT, check=True, capture_output=True,
                                     text=True).stdout)


def linked_packages(meta, root_name, target, cargo_args):
    """The third-party packages the build links: `cargo tree` resolves features for this build
    alone, where `cargo metadata` unifies them with dev-dependencies across the workspace."""
    command = ["cargo", "tree", "--locked", "-p", root_name, "-e", "normal,build", "--target", target,
               "--prefix", "none", "--format", "{p}", *cargo_args]
    tree = subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True).stdout
    linked = {tuple(line.split()[:2]) for line in tree.splitlines() if line.strip()}
    workspace = set(meta["workspace_members"])
    third = [p for p in meta["packages"]
             if p["id"] not in workspace and (p["name"], "v" + p["version"]) in linked]
    return sorted(third, key=lambda p: (p["name"], p["version"]))


def license_files(package):
    directory = Path(package["manifest_path"]).parent
    files = {path for path in directory.iterdir()
             if path.is_file() and path.name.lower().startswith(LICENSE_PREFIXES)}
    if package.get("license_file"):
        declared = directory / package["license_file"]
        if declared.is_file():
            files.add(declared)
    for name in NESTED.get(package["name"], []):
        path = directory / name
        if not path.is_file():
            raise SystemExit(f"{package['name']} {package['version']}: no {name} (see NESTED)")
        files.add(path)
    return sorted(files)


def header_notice(package):
    """The license comment a crate without license files carries at the top of its source."""
    lib = Path(package["manifest_path"]).parent / "src" / "lib.rs"
    if not lib.is_file():
        return None
    lines = []
    for line in lib.read_text(errors="replace").splitlines():
        stripped = line.strip()
        if stripped.startswith(("/*", "*", "//")) and not stripped.startswith(("//!", "///")):
            lines.append(line)
        elif stripped or lines:
            break
    text = "\n".join(lines)
    return text if "copyright" in text.lower() else None


def section(title, body):
    return f"{'=' * 100}\n{title}\n{'=' * 100}\n\n{body.rstrip()}\n\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--target", default="x86_64-unknown-linux-musl")
    parser.add_argument("--package", default="ours")
    parser.add_argument("-o", "--output", type=Path)
    parser.add_argument("cargo_args", nargs="*", help="feature flags for cargo metadata")
    args = parser.parse_args()

    meta = metadata(args.target, args.cargo_args)
    packages = linked_packages(meta, args.package, args.target, args.cargo_args)
    out = [section("ours", (ROOT / "LICENSE").read_text().splitlines()[0] + "\nGPL-3.0-or-later: "
                   "the full text is in the file LICENSE shipped with this binary.")]
    out.append(section("ours: NOTICE", (ROOT / "NOTICE").read_text()))
    for path in sorted((ROOT / "LICENSES").iterdir()):
        out.append(section(f"ours: LICENSES/{path.name}", path.read_text()))
    for title, url, body in TOOLCHAIN:
        out.append(section(f"{title}\n{url}", body))

    unlicensed, without_text = [], []
    for package in packages:
        expression = package.get("license")
        files = license_files(package)
        if not expression and not files:
            unlicensed.append(f"{package['name']} {package['version']}")
            continue
        head = [f"License: {expression or 'see the files below'}"]
        if package.get("repository"):
            head.append(f"Source: {package['repository']}")
        body = "\n".join(head) + "\n"
        directory = Path(package["manifest_path"]).parent
        for path in files:
            text = path.read_text(errors="replace")
            body += f"\n--- {path.relative_to(directory)} ---\n\n{text.rstrip()}\n"
        notice = None if files else header_notice(package)
        sibling = SIBLINGS.get(package["name"])
        if notice:
            body += f"\n--- src/lib.rs ---\n\n{notice}\n"
        elif not files and sibling:
            body += f"\nThe license text is the one of {sibling}, from the same repository, above.\n"
        elif not files:
            without_text.append(f"{package['name']} {package['version']} ({expression})")
            body += "\nThe crate ships no license file; its license is the expression above.\n"
        out.append(section(f"{package['name']} {package['version']}", body))

    text = "".join(out)
    if args.output:
        args.output.write_text(text)
    else:
        sys.stdout.write(text)
    print(f"{len(packages)} third-party crates, {len(without_text)} without a license file",
          file=sys.stderr)
    for name in without_text:
        print(f"no license file: {name}", file=sys.stderr)
    for name in unlicensed:
        print(f"no license declared: {name}", file=sys.stderr)
    return 1 if unlicensed else 0


if __name__ == "__main__":
    sys.exit(main())
