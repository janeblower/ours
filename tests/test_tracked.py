"""What tests/tracked.py refuses to see tracked, in a repository of its own."""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

SCRIPT = Path(__file__).resolve().parent / "tracked.py"


class Tracked(unittest.TestCase):
    def check(self, *names):
        with TemporaryDirectory() as directory:
            git = ["git", "-C", directory]
            subprocess.run([*git, "init", "-q"], check=True)
            for name in names:
                path = Path(directory) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            subprocess.run([*git, "add", "--force", "."], check=True)
            done = subprocess.run([sys.executable, SCRIPT], cwd=directory, capture_output=True, text=True)
            self.assertIn(done.returncode, (0, 1), done.stderr)
            self.assertEqual(done.returncode == 1, bool(done.stderr))
            return {line.split(": ", 1)[1] for line in done.stderr.splitlines()}

    def test_output_and_notes_are_named_and_sources_are_not(self):
        sources = ["README.md", "docs/architecture/layers.md", "src/target.rs", "docs/AUDIT.txt",
                   "app/ui/web/src/dist.js", "modules/dns/reviewers.md"]
        self.assertEqual(self.check(*sources), set())
        forbidden = {"CLAUDE.md", "docs/CLAUDE.local.md", "target/debug/ours", "tests/__pycache__/a.py",
                     "docs/superpowers/plan.txt", "a.pyc", "b/run.log", "REVIEW-2.md", "docs/AUDIT.md",
                     "app/ui/web/dist/app.js", ".claude/settings.json", "файл.orig"}
        self.assertEqual(self.check(*sources, *forbidden), forbidden)


if __name__ == "__main__":
    unittest.main()
