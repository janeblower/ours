"""Which fuzz crates tests/fuzz_affected.py picks for a change, and that they build what ships."""
from pathlib import Path
import subprocess
import sys
import tomllib
import unittest

from fuzz_affected import affected, shard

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

    def test_no_crate_prints_no_line(self):
        script = Path(__file__).resolve().parent / "fuzz_affected.py"
        run = subprocess.run([sys.executable, str(script), "HEAD"], cwd=script.parent,
                             check=True, capture_output=True, text=True)
        self.assertEqual(run.stdout, "")


class Shards(unittest.TestCase):
    def test_shards_split_every_target_once_and_evenly(self):
        targets = {"b/fuzz": ["x"], "a/fuzz": ["p", "q", "r", "s"], "c/fuzz": ["y", "z"]}
        self.assertEqual(shard(targets, 0, 3), ["a/fuzz p q"])
        for count in (1, 3, 7, 9):
            parts = [shard(targets, index, count) for index in range(count)]
            sizes = [sum(len(line.split()) - 1 for line in part) for part in parts]
            self.assertLessEqual(max(sizes) - min(sizes), 1)
            split = [(line.split()[0], name) for part in parts for line in part
                     for name in line.split()[1:]]
            self.assertEqual(split, [(fuzz, name) for fuzz in sorted(targets) for name in targets[fuzz]])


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
