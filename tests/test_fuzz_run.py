"""What tests/fuzz_run.sh does with a failing target, against a stand-in for cargo."""
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

SCRIPT = Path(__file__).resolve().parent / "fuzz_run.sh"
# `replay` fails on its saved inputs, `found` while it is fuzzed, and both keep the input.
CARGO = """#!/bin/sh
case "$*" in
*"fuzz list"*) printf 'replay\\nfound\\nsound\\n' ;;
*) echo "$*" >>"$RAN"
    case "$*" in
    *" replay "*-runs=0*) t=replay ;;
    *" found "*-max_total_time*) t=found ;;
    *) exit 0 ;;
    esac
    mkdir -p "fuzz/artifacts/$t"; touch "fuzz/artifacts/$t/crash-$t"; exit 77 ;;
esac
"""


class Run(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(TemporaryDirectory()))
        (self.temp / "bin").mkdir()
        cargo = self.temp / "bin/cargo"
        cargo.write_text(CARGO)
        cargo.chmod(0o755)
        (self.temp / "a/fuzz").mkdir(parents=True)
        (self.temp / "Cargo.lock").touch()
        subprocess.run(["git", "init", "-q", self.temp], check=True)

    def fuzz(self, line, *seconds):
        (self.temp / "crates").write_text(line + "\n")
        done = subprocess.run(
            [SCRIPT, self.temp / "crates", "target", *seconds], cwd=self.temp,
            capture_output=True, text=True,
            env=os.environ | {"PATH": f"{self.temp / 'bin'}:{os.environ['PATH']}",
                              "RAN": str(self.temp / "ran"),
                              "GITHUB_STEP_SUMMARY": str(self.temp / "summary")})
        return done, (self.temp / "ran").read_text()

    def test_failed_targets_are_listed_after_the_others_ran(self):
        done, ran = self.fuzz("a/fuzz", "5")
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn(" sound fuzz/corpus/sound -- -max_total_time=5", ran)
        summary = (self.temp / "summary").read_text()
        self.assertIn("- a/fuzz replay: crash-replay\n- a/fuzz found: crash-found\n", summary)
        self.assertNotIn("sound", summary)
        self.assertIn(summary, done.stderr)

    def test_only_the_targets_named_run(self):
        done, ran = self.fuzz("a/fuzz sound")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(ran.count("fuzz run"), 1)


if __name__ == "__main__":
    unittest.main()
