#!/usr/bin/env python3
"""Print `true` when a change can reach the end-to-end scenarios, `false` when it cannot: they run
the ours binary and tests/e2e, so only paths known to be in neither are skipped, and anything
unknown runs them.

    tests/e2e_affected.py <base>   # changes between <base> and HEAD
    tests/e2e_affected.py          # always true
"""
import subprocess
import sys

# Texts and checks that neither go into the binary nor are read by a scenario. Not the crates'
# tests/ and examples/: dns-quic copies certificates from a tests/data and builds an example.
INERT_PREFIXES = (
    "docs/", "examples/", "LICENSES/", "tests/dashboard/", "tests/interop/",
    ".github/ISSUE_TEMPLATE/",
)
INERT_FILES = {
    "LICENSE", "NOTICE", "clippy.toml", "deny.toml", ".gitignore",
    ".github/dependabot.yml", ".github/pull_request_template.md",
    "tests/features.py", "tests/layers.py", "tests/tracked.py", "tests/size.py",
    "tests/size.toml", "tests/size-router.toml", "tests/fuzz_affected.py", "tests/fuzz_run.sh",
    "tests/release_smoke.sh", "tests/git_advisories.py", "tests/fuzz_corpus.sh",
    ".github/workflows/fuzz.yml", ".github/workflows/deny.yml",
}


def inert(path):
    parts = path.split("/")
    return (path in INERT_FILES
            or path.endswith(".md")
            or path.startswith(INERT_PREFIXES)
            or (parts[0] == "tests" and len(parts) == 2 and parts[1].startswith("test_"))
            # A fuzz crate is outside the workspace and the binary.
            or "fuzz" in parts[:-1])


def affected(changed):
    return not changed or not all(inert(path) for path in changed)


def main():
    if len(sys.argv) < 2:
        print("true")
        return
    diff = subprocess.run(["git", "diff", "--name-only", f"{sys.argv[1]}...HEAD"],
                          capture_output=True, text=True)
    print("true" if diff.returncode != 0 or affected(diff.stdout.split()) else "false")


if __name__ == "__main__":
    main()
