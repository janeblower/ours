#!/usr/bin/env python3
"""Count the functions of ours that are `unsafe` or hold an `unsafe` block, for the badge of the README.

    python3 tests/unsafe_functions.py >> "$GITHUB_OUTPUT"

Only code of the binary counts: no tests, fuzz targets, examples or build scripts, no crates that
only check others, and no dependencies. The functions found are listed on stderr."""
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
# Workspace crates that are not part of the binary.
TOOLS = ("app/allocs/", "crates/testkit/")
NOT_CODE = re.compile(
    r"""//[^\n]*|/\*.*?\*/|\b(?:br|cr|r)(\#*)".*?"\1|"(?:\\.|[^"\\])*"|'(?:\\[^\n]?[^'\n]*|[^'\\\n])'""", re.S)
TEST = re.compile(r"#\[\s*(?:cfg\(\s*(?:all\(\s*)?test\b|(?:\w+::)*test\b)")
FUNCTION = re.compile(r'\b(unsafe\s+)?(?:extern\s+(?:""\s*)?)?fn\s+((?:r#)?\w+)')


def item_end(code, start):
    """Where the item at `start` ends: after its body, or after the `;` of one that has none."""
    depth = 0
    for match in re.compile(r"[()\[\]{};]").finditer(code, start):
        char = match[0]
        if char in "([{":
            depth += 1
        elif char != ";":
            depth -= 1
        if depth < 0:
            return match.start()
        if depth == 0 and char in ";}":
            return match.end()
    return len(code)


def without_tests(source):
    """The code of `source` without comments, literals and test items, and the names of its test
    modules that are files of their own."""
    code = NOT_CODE.sub(lambda match: " " if match[0].startswith("/") else '""', source)
    kept, modules, position = [], [], 0
    for match in TEST.finditer(code):
        if match.start() < position:
            continue
        end = item_end(code, match.start())
        modules += re.findall(r"\bmod\s+(\w+)\s*;", code[match.start():end])
        kept.append(code[position:match.start()])
        position = end
    return "".join(kept) + code[position:], modules


def functions(code):
    """The name of each function of `code`, and whether it is unsafe or holds an unsafe block."""
    for match in FUNCTION.finditer(code):
        body = code[match.end():item_end(code, match.end())]
        yield match[2], bool(match[1] or re.search(r"\bunsafe\s*\{", body))


def count(sources):
    """The functions of `sources`, a map of paths to texts, and those of them with unsafe code."""
    parsed, tests = {}, set()
    for path, source in sources.items():
        parsed[path], modules = without_tests(source)
        directory = path.parent if path.name in ("lib.rs", "main.rs", "mod.rs") else path.with_suffix("")
        tests.update(directory / name for name in modules)
    total, found = 0, []
    for path, code in parsed.items():
        if tests.intersection([path.with_suffix(""), *path.parents]):
            continue
        for name, is_unsafe in functions(code):
            total += 1
            if is_unsafe:
                found.append(f"{path}: {name}")
    return total, found


def main():
    names = subprocess.run(
        ["git", "ls-files", "-z", "*/src/*.rs"], cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout.split("\0")
    paths = [Path(name) for name in names if name and not name.startswith(TOOLS)]
    total, found = count({path: (ROOT / path).read_text() for path in paths
                          if not {"tests", "fuzz", "examples"}.intersection(path.parts)})
    print(*found, sep="\n", file=sys.stderr)
    print(f"unsafe={len(found)} of {total} ({len(found) / total:.2%})")


if __name__ == "__main__":
    main()
