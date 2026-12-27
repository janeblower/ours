"""What tests/affected.py lets CI skip."""
import unittest

from affected import affected

EVERYTHING = {"code", "docs", "dashboard", "e2e"}


class Affected(unittest.TestCase):
    def test_texts_run_nothing(self):
        self.assertEqual(affected(["CHANGELOG.md", "docs/architecture/layers.md",
                                   "docs/.vitepress/config.mts", ".github/workflows/pages.yml",
                                   "formal/lean/Spec.lean", ".github/workflows/lean.yml",
                                   "formal/tla/run.py", ".github/workflows/tla.yml",
                                   "modules/system/tls/roots/README.md"]), set())

    def test_texts_with_examples_run_the_docs_tests(self):
        for path in ["README.ru.md", "docs/usage/cli.md", "docs/ru/usage/cli.md",
                     "examples/web-only.yaml"]:
            self.assertEqual(affected(["CHANGELOG.md", path]), {"docs"}, path)

    def test_the_dashboard_runs_its_own_tests(self):
        for path in ["app/ui/web/src/style.css", "app/ui/web/bun.lock",
                     "tests/dashboard/tabs.mjs"]:
            self.assertEqual(affected(["CHANGELOG.md", path]), {"dashboard"}, path)
        self.assertEqual(affected(["docs/usage/admin-api.json"]), {"docs", "dashboard"})

    def test_code_and_the_harness_run_everything(self):
        for path in ["modules/system/tls/src/lib.rs", "app/ui/src/http.rs", "app/ui/build.rs",
                     "Cargo.lock", "tests/run.py", "tests/e2e/Dockerfile", "tests/affected.py",
                     ".github/workflows/ci.yml", "modules/system/tls/tests/data/ca.pem",
                     "build.toml", "dist/install.sh", "docs.rs"]:
            self.assertEqual(affected(["docs/a.md", "app/ui/web/src/store.js", path]), EVERYTHING, path)

    def test_code_that_cannot_reach_the_scenarios_skips_them(self):
        for path in ["deny.toml", "libs/wire/fuzz/seeds/addr/1", "tests/test_size.py",
                     ".github/dependabot.yml", "tests/interop/vless_singbox.py"]:
            self.assertEqual(affected([path]), EVERYTHING - {"e2e"}, path)

    def test_an_empty_diff_runs_everything(self):
        self.assertEqual(affected([]), EVERYTHING)


if __name__ == "__main__":
    unittest.main()
