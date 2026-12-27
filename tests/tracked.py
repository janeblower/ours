#!/usr/bin/env python3
"""Check that git tracks no build output, Python bytecode, logs, working notes or local assistant
settings: .gitignore keeps them out of `git add .`, this catches a forced add and a clone whose
ignore rules were lost."""
from pathlib import PurePosixPath
import subprocess
import sys

FORBIDDEN_NAMES = {"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "HANDOFF.md", ".DS_Store"}
FORBIDDEN_DIRS = {"__pycache__", ".claude", "target", "node_modules", ".lake", "superpowers",
                  "REVIEW.d", "AUDIT.d"}
FORBIDDEN_SUFFIXES = {".pyc", ".pyo", ".log", ".orig", ".rej", ".swp"}
# Working notes of reviews and audits, kept next to a checkout by hand.
FORBIDDEN_PREFIXES = ("REVIEW", "AUDIT", "ROUND")
# The builds of the docs site and the dashboard.
FORBIDDEN_PATHS = ("docs/.vitepress/dist/", "docs/.vitepress/cache/", "app/ui/web/dist/")


def main():
    files = subprocess.run(
        ["git", "ls-files", "-z"], check=True, capture_output=True, text=True,
    ).stdout.split("\0")
    bad = []
    for name in filter(None, files):
        path = PurePosixPath(name)
        if (path.name in FORBIDDEN_NAMES or path.suffix in FORBIDDEN_SUFFIXES
                or FORBIDDEN_DIRS.intersection(path.parts[:-1])
                or (path.suffix == ".md" and path.name.startswith(FORBIDDEN_PREFIXES))
                or name.startswith(FORBIDDEN_PATHS)):
            bad.append(name)
    for name in bad:
        print(f"tracked but should not be: {name}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
