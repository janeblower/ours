"""Where tests/fuzz_corpus.sh takes each fuzz crate's corpus from, against a stand-in for gh."""
import os
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest

SCRIPT = Path(__file__).resolve().parent / "fuzz_corpus.sh"
# Runs are directories of $RUNS, newest first by name; an artifact is a directory of its run.
GH = """#!/bin/sh
case "$1 $2" in
"run list") ls -r "$RUNS" ;;
"run download") [ ! -e "$RUNS/$3/broken" ] && mkdir -p "$7" && cp -r "$RUNS/$3"/fuzz-corpus-* "$7" ;;
"api "*) run=${2#*/runs/}; ls "$RUNS/${run%%/*}" | grep fuzz-corpus- || true ;;
*) exit 2 ;;
esac
"""


class Corpus(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(TemporaryDirectory()))
        for name in ("bin", "runs", "work"):
            (self.temp / name).mkdir()
        gh = self.temp / "bin/gh"
        gh.write_text(GH)
        gh.chmod(0o755)

    def pack(self, run, shard, *crates):
        """A run's artifact of one shard, each crate's corpus one input named for the run."""
        artifact = self.temp / "runs" / run / f"fuzz-corpus-{shard}"
        artifact.mkdir(parents=True)
        source = self.temp / "input"
        source.write_text(run)
        with tarfile.open(artifact / "fuzz-corpus.tgz", "w:gz") as archive:
            for crate in crates:
                archive.add(source, f"{crate}/corpus/parse/{run}")

    def take(self, *crates, targets=""):
        listed = self.temp / "crates"
        listed.write_text("".join(f"{crate}{targets}\n" for crate in crates))
        done = subprocess.run(
            [SCRIPT, listed], cwd=self.temp / "work", capture_output=True, text=True,
            env=os.environ | {"PATH": f"{self.temp / 'bin'}:{os.environ['PATH']}",
                              "RUNS": str(self.temp / "runs")})
        inputs = {crate: sorted(path.name for path in (self.temp / "work" / crate).glob("corpus/parse/*"))
                  for crate in crates}
        return done, inputs

    def test_a_shard_that_left_none_keeps_its_older_corpus(self):
        self.pack("1", 0, "a/fuzz")
        self.pack("1", 1, "b/fuzz")
        self.pack("2", 0, "a/fuzz")
        (self.temp / "runs/3").mkdir()
        done, inputs = self.take("a/fuzz", "b/fuzz", "new/fuzz")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(inputs, {"a/fuzz": ["2"], "b/fuzz": ["1"], "new/fuzz": []})

    def test_a_crate_that_moved_to_another_shard_keeps_its_corpus(self):
        self.pack("1", 0, "a/fuzz", "b/fuzz")
        done, inputs = self.take("b/fuzz")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(inputs, {"b/fuzz": ["1"]})

    def test_a_crate_split_between_shards_takes_what_each_of_them_found(self):
        self.pack("1", 0, "a/fuzz")
        self.pack("1", 1, "a/fuzz")
        found = self.temp / "runs/1/fuzz-corpus-1/fuzz-corpus.tgz"
        with tarfile.open(found, "w:gz") as archive:
            archive.add(self.temp / "input", "a/fuzz/corpus/parse/other")
        done, inputs = self.take("a/fuzz", targets=" parse")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(inputs, {"a/fuzz": ["1", "other"]})

    def test_a_failed_download_is_not_an_absent_corpus(self):
        self.pack("1", 0, "a/fuzz")
        self.pack("2", 0, "a/fuzz")
        (self.temp / "runs/2/broken").touch()
        done, inputs = self.take("a/fuzz")
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertEqual(inputs, {"a/fuzz": []})


if __name__ == "__main__":
    unittest.main()
