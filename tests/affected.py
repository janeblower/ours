#!/usr/bin/env python3
"""Print what CI has to run for a change, a `name=true|false` line each:

    code       everything: some path is neither a text nor a file of the dashboard
    docs       the tests of the examples in the usage docs and the READMEs
    dashboard  the build of the dashboard and its tests
    e2e        the end-to-end scenarios

Only paths known to reach nothing else are skipped; anything unknown runs everything.

    tests/affected.py <base>   # changes between <base> and HEAD
    tests/affected.py          # all true
"""
import subprocess
import sys

# In neither the binary nor a check, save for DOCS and DASHBOARD. The site, the release, the proofs and
# the models have workflows of their own. dist/install.sh is not here: a netns scenario runs it.
TEXTS = (
    "docs/", "examples/", ".github/ISSUE_TEMPLATE/",
    ".github/workflows/pages.yml", ".github/workflows/release.yml",
    "formal/lean/", ".github/workflows/lean.yml", "formal/tla/", ".github/workflows/tla.yml",
)
# What app/ours/tests/docs.rs reads.
DOCS = ("README.md", "README.ru.md", "docs/usage/", "docs/ru/usage/", "examples/")
# test_admin.py checks the API against its schema in the docs.
DASHBOARD = ("app/ui/web/", "tests/dashboard/", "docs/usage/admin-api.json")

# Code and checks that neither go into the binary nor are read by a scenario. Not the crates'
# tests/ and examples/: dns-quic copies certificates from a tests/data and builds an example.
NOT_E2E_PREFIXES = ("LICENSES/", "tests/interop/")
NOT_E2E_FILES = {
    "LICENSE", "NOTICE", "clippy.toml", "deny.toml", ".gitignore", ".github/dependabot.yml",
    "tests/features.py", "tests/layers.py", "tests/tracked.py", "tests/size.py",
    "tests/size.toml", "tests/size-router.toml", "tests/fuzz_affected.py", "tests/fuzz_run.sh",
    "tests/release_smoke.sh", "tests/git_advisories.py", "tests/fuzz_corpus.sh",
    "tests/unsafe_functions.py", ".github/workflows/fuzz.yml", ".github/workflows/deny.yml",
}


def reaches_e2e(path):
    parts = path.split("/")
    return not (path in NOT_E2E_FILES
                or path.startswith(NOT_E2E_PREFIXES)
                or (parts[0] == "tests" and len(parts) == 2 and parts[1].startswith("test_"))
                # A fuzz crate is outside the workspace and the binary.
                or "fuzz" in parts[:-1])


def affected(changed):
    """The names to run; an empty change, which a diff of a real one never is, runs everything."""
    if not changed:
        return {"code", "docs", "dashboard", "e2e"}
    code = [path for path in changed
            if not path.startswith(TEXTS + DASHBOARD) and not path.endswith(".md")]
    run = set()
    if code:
        run |= {"code", "docs", "dashboard"}
    if any(path.startswith(DOCS) for path in changed):
        run.add("docs")
    if any(path.startswith(DASHBOARD) for path in changed):
        run.add("dashboard")
    if any(map(reaches_e2e, code)):
        run.add("e2e")
    return run


def main():
    changed = []
    if len(sys.argv) > 1:
        # A file moved out of the code counts by its old path too.
        changed = subprocess.run(
            ["git", "diff", "--name-only", "--no-renames", f"{sys.argv[1]}...HEAD"],
            check=True, capture_output=True, text=True).stdout.splitlines()
    run = affected(changed)
    for name in ("code", "docs", "dashboard", "e2e"):
        print(f"{name}={str(name in run).lower()}")


if __name__ == "__main__":
    main()
