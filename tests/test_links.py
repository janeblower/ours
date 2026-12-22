"""Check tests/links.py on a fixture: anchors as GitHub derives them, missing files and anchors."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import links  # noqa: E402


class Links(unittest.TestCase):
    def test_broken_links_are_named(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.md").write_text("# Top\n\n## `ciphers`\n\n## Быстрый старт\n\n## Own {#own}\n")
            (root / "b.md").write_text(
                "[x](a.md#ciphers) [y](a.md#быстрый-старт) [o](a.md#own) [s](https://e.example/#x)\n"
                "[z](a.md#nope) [w](missing.md) `[c](gone.md)`\n```\n[f](fenced.md)\n```\n"
            )
            found = [problem.split(": ", 1)[1] for problem in links.broken(root / "b.md")]
        self.assertEqual(found, ["a.md#nope: no such anchor", "missing.md: no such file"])


if __name__ == "__main__":
    unittest.main()
