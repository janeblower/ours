"""Which fuzz crates tests/fuzz_affected.py picks for a change, and that they build what ships."""
from pathlib import Path
import tomllib
import unittest

from fuzz_affected import affected

FUZZERS = {"libs/wire/fuzz": {"libs/wire"}, "libs/h2/fuzz": {"libs/h2"}}
GRAPH = {"libs/h2": {"libs/wire"}, "libs/wire": set()}


class Affected(unittest.TestCase):
    def pick(self, *changed):
        return affected(list(changed), FUZZERS, GRAPH)

    def test_a_dependency_reaches_its_fuzzers_transitively(self):
        self.assertEqual(self.pick("libs/wire/src/lib.rs"), ["libs/h2/fuzz", "libs/wire/fuzz"])
        self.assertEqual(self.pick("libs/h2/src/lib.rs"), ["libs/h2/fuzz"])

    def test_a_fuzz_crate_own_files_select_only_it(self):
        self.assertEqual(self.pick("libs/wire/fuzz/seeds/addr/1"), ["libs/wire/fuzz"])

    def test_unrelated_and_shared_changes(self):
        self.assertEqual(self.pick("docs/usage/README.md"), [])
        self.assertEqual(self.pick("Cargo.lock"), ["libs/h2/fuzz", "libs/wire/fuzz"])
        self.assertEqual(self.pick(".cargo/config.toml"), ["libs/h2/fuzz", "libs/wire/fuzz"])
        self.assertEqual(self.pick("tests/fuzz_run.sh"), ["libs/h2/fuzz", "libs/wire/fuzz"])


class Manifests(unittest.TestCase):
    def test_fuzz_crates_patch_crates_io_as_the_workspace_does(self):
        # Fuzz crates are outside the workspace: its [patch] does not reach them.
        root = Path(__file__).resolve().parents[1]
        want = tomllib.loads((root / "Cargo.toml").read_text()).get("patch", {})
        for manifest in sorted(root.glob("**/fuzz/Cargo.toml")):
            if "target" in manifest.relative_to(root).parts:
                continue
            got = tomllib.loads(manifest.read_text()).get("patch", {})
            for name, crates in got.items():
                for crate, source in crates.items():
                    with self.subTest(manifest=str(manifest.relative_to(root)), crate=crate):
                        self.assertEqual(source, want.get(name, {}).get(crate))


if __name__ == "__main__":
    unittest.main()
