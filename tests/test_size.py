"""The tolerance of tests/size.py."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from size import compare  # noqa: E402


class CompareTest(unittest.TestCase):
    def test_within_tolerance(self):
        self.assertEqual(compare({"full": 10_000_000}, {"full": 10_090_000}), [])

    def test_growth_and_shrink_fail(self):
        self.assertEqual(len(compare({"full": 10_000_000}, {"full": 10_110_000})), 1)
        self.assertEqual(len(compare({"full": 10_000_000}, {"full": 9_890_000})), 1)

    def test_small_binary_gets_the_byte_floor(self):
        self.assertEqual(compare({"router": 1_000_000}, {"router": 1_015_000}), [])

    def test_missing_entry(self):
        self.assertEqual(len(compare({}, {"full": 1})), 1)


if __name__ == "__main__":
    unittest.main()
