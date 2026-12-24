#!/usr/bin/env python3
"""Print the fuzz crates a change can affect, one directory per line: those whose own files or
whose workspace path dependencies, followed transitively, hold a changed file. A change to what
every build shares (the lockfile, the toolchain, the root manifest, CI) selects all of them.

    tests/fuzz_affected.py <base>   # changes between <base> and HEAD
    tests/fuzz_affected.py          # every fuzz crate
    tests/fuzz_affected.py --shard 3/20
        # the fourth of twenty equal parts of all targets: a crate, then its targets in this part
"""
import json
import subprocess
import sys
import tomllib
from pathlib import PurePosixPath

EVERYTHING = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/", ".github/workflows/ci.yml",
              "tests/fuzz_run.sh", "tests/fuzz_affected.py")


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def normalize(path):
    parts = []
    for part in PurePosixPath(path).parts:
        if part == "..":
            parts.pop()
        elif part != ".":
            parts.append(part)
    return "/".join(parts)


def path_deps(manifest, deps):
    """The directories of the path dependencies a manifest's [dependencies] names."""
    base = PurePosixPath(manifest).parent
    return {normalize(base / dep["path"]) for dep in deps.values()
            if isinstance(dep, dict) and "path" in dep}


def workspace_graph(root):
    """Each workspace package directory to the package directories it builds with."""
    meta = json.loads(subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        check=True, capture_output=True, text=True, cwd=root,
    ).stdout)
    graph = {}
    for package in meta["packages"]:
        here = normalize(PurePosixPath(package["manifest_path"]).parent.relative_to(root))
        graph[here] = {
            normalize(PurePosixPath(dep["path"]).relative_to(root))
            for dep in package["dependencies"]
            if dep.get("path") and dep["kind"] in (None, "build")
        }
    return graph


def closure(start, graph):
    seen, todo = set(), list(start)
    while todo:
        directory = todo.pop()
        if directory not in seen:
            seen.add(directory)
            todo.extend(graph.get(directory, ()))
    return seen


def under(path, directory):
    return path == directory or path.startswith(directory + "/")


def affected(changed, fuzzers, graph):
    """The fuzz crates (directory -> its direct path deps) that one of `changed` reaches."""
    if any(path == shared or (shared.endswith("/") and path.startswith(shared))
           for path in changed for shared in EVERYTHING):
        return sorted(fuzzers)
    # A fuzz crate sits inside the crate it fuzzes: its seeds and targets are its own alone.
    code = [path for path in changed if not any(under(path, fuzz) for fuzz in fuzzers)]
    return [fuzz for fuzz, deps in sorted(fuzzers.items())
            if any(under(path, fuzz) for path in changed)
            or any(under(path, directory) for path in code for directory in closure(deps, graph))]


def shard(targets, index, count):
    """Part `index` of `count` of the targets (directory -> their names), a line per crate. Taken in
    a row, not every n-th: a part then builds two or three crates."""
    every = [(fuzz, name) for fuzz, names in sorted(targets.items()) for name in names]
    lines = {}
    for fuzz, name in every[len(every) * index // count:len(every) * (index + 1) // count]:
        lines.setdefault(fuzz, [fuzz]).append(name)
    return [" ".join(line) for line in lines.values()]


def show(lines):
    """A line each, and none for no lines: CI takes any output for a crate."""
    for line in lines:
        print(line)


def main():
    root = PurePosixPath(git("rev-parse", "--show-toplevel").strip())
    fuzzers, targets = {}, {}
    for manifest in git("-C", str(root), "ls-files", "*/fuzz/Cargo.toml").split():
        with open(root / manifest, "rb") as file:
            parsed = tomllib.load(file)
        fuzz = str(PurePosixPath(manifest).parent)
        fuzzers[fuzz] = path_deps(manifest, parsed.get("dependencies", {}))
        targets[fuzz] = [target["name"] for target in parsed.get("bin", [])]
    if len(sys.argv) < 2:
        show(sorted(fuzzers))
        return
    if sys.argv[1] == "--shard":
        show(shard(targets, *map(int, sys.argv[2].split("/"))))
        return
    changed = git("-C", str(root), "diff", "--name-only", f"{sys.argv[1]}...HEAD").split()
    show(affected(changed, fuzzers, workspace_graph(root)))


if __name__ == "__main__":
    main()
