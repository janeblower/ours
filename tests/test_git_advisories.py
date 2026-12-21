"""Which crates tests/git_advisories.py checks in place of their git sources."""
import tomllib
import unittest

from git_advisories import git_packages, manifest

LOCK = {"package": [
    {"name": "quinn-proto", "version": "0.11.19", "source": "git+https://example.org/quinn?rev=1#1"},
    {"name": "quinn-proto", "version": "0.11.19", "source": "git+https://example.org/quinn?rev=1#1"},
    {"name": "bytes", "version": "1.0.0", "source": "registry+https://github.com/rust-lang/crates.io-index"},
    {"name": "ours", "version": "0.1.0"},
]}


class GitAdvisories(unittest.TestCase):
    def test_only_git_packages_stand_in_at_their_exact_version(self):
        self.assertEqual(git_packages(LOCK), [("quinn-proto", "0.11.19")])
        dependencies = tomllib.loads(manifest(git_packages(LOCK)))["dependencies"]
        self.assertEqual(list(dependencies.values()), [{"package": "quinn-proto", "version": "=0.11.19"}])


if __name__ == "__main__":
    unittest.main()
