"""Which fuzz crates tests/fuzz_affected.py picks for a change."""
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


if __name__ == "__main__":
    unittest.main()
