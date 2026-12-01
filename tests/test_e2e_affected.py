"""When tests/e2e_affected.py lets the end-to-end scenarios be skipped."""
import unittest

from e2e_affected import affected


class Affected(unittest.TestCase):
    def test_what_cannot_reach_the_scenarios_skips_them(self):
        self.assertFalse(affected(["docs/usage/README.md", "README.ru.md", "deny.toml"]))
        self.assertFalse(affected(["libs/wire/fuzz/seeds/addr/1", "tests/test_size.py"]))
        self.assertFalse(affected([".github/dependabot.yml", "tests/dashboard/test_admin.py"]))

    def test_code_and_the_harness_run_them(self):
        for path in ["modules/system/tls/src/lib.rs", "app/ui/assets/app.js", "Cargo.lock",
                     "tests/run.py", "tests/e2e/Dockerfile", ".github/workflows/ci.yml",
                     "modules/system/tls/tests/data/ca.pem", "build.toml", "dist/x", "docs.rs"]:
            self.assertTrue(affected(["docs/a.md", path]), path)

    def test_an_empty_diff_runs_them(self):
        self.assertTrue(affected([]))


if __name__ == "__main__":
    unittest.main()
