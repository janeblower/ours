"""The tolerance of tests/size.py."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from size import compare  # noqa: E402


class CompareTest(unittest.TestCase):
    def check(self, name, want, size, problems, shrunk):
        found = compare({name: want}, {name: size})
        self.assertEqual(tuple(map(len, found)), (problems, shrunk), (name, want, size, found))

    def test_growth(self):
        self.check("full", 10_000_000, 10_300_000, 0, 0)
        self.check("full", 10_000_000, 10_300_001, 1, 0)
        self.check("router", 10_000_000, 10_200_000, 0, 0)
        self.check("router", 10_000_000, 10_200_001, 1, 0)

    def test_shrink_is_only_reported(self):
        self.check("full", 10_000_000, 9_700_000, 0, 0)
        self.check("full", 10_000_000, 9_699_999, 0, 1)

    def test_small_binary_gets_the_byte_floor(self):
        self.check("router", 100_000, 116_384, 0, 0)
        self.check("router", 100_000, 116_385, 1, 0)

    def test_missing_entry(self):
        problems, _ = compare({}, {"full": 1})
        self.assertEqual(len(problems), 1)


if __name__ == "__main__":
    unittest.main()
