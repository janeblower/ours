"""Exercise the reporter as a subprocess: logs, failures, exit codes and interruption."""
import fcntl
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

RUNNER = Path(__file__).with_name("run.py")
E2E = Path(__file__).with_name("e2e") / "run.sh"


class Reporter(unittest.TestCase):
    def run_check(self, source, *options, code=0):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "check.log"
            fixture = Path(directory) / "fixture.py"
            fixture.write_text(source)
            result = subprocess.run(
                [sys.executable, str(RUNNER), "--log", str(log), *options, "--",
                 sys.executable, str(fixture)], capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(result.returncode, code, result.stdout + result.stderr)
            return result.stdout, log.read_bytes()

    def test_cargo_suites_are_summed_without_printing_successes(self):
        source = """import sys
print('Compiling crate')
print('test success ... ok')
print('test result: ok. 3 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 0.1s')
print('test result: ok. 4 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.1s')
print('stderr detail', file=sys.stderr)
"""
        output, log = self.run_check(source)
        self.assertIn("7 passed, 0 failed, 3 ignored (2 suites)", output)
        self.assertNotIn("test success ... ok", output)
        self.assertIn(b"test success ... ok", log)
        self.assertIn(b"stderr detail", log)

    def test_capability_skips_are_counted_and_listed(self):
        source = """import os
with open(os.environ['OURS_SKIP_LOG'], 'a') as skips:
    skips.write('forms::spliced zerocopy\\n')
print('test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.1s')
"""
        output, log = self.run_check(source)
        self.assertIn("1 skipped for a missing capability", output)
        self.assertIn(b"skipped: forms::spliced zerocopy", log)

    def test_failure_keeps_exit_code_and_bounds_large_diagnostics(self):
        source = """import sys
print('test broken ... FAILED')
print('thread broken panicked at file.rs:17:')
print('expected 1, got 2')
for i in range(5000): print('noise' * 300)
print('test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.1s')
sys.exit(101)
"""
        output, log = self.run_check(source, code=101)
        self.assertIn("FAIL exit=101", output)
        self.assertIn("expected 1, got 2", output)
        self.assertIn("0 passed, 1 failed", output)
        self.assertLess(len(output.splitlines()), 50)
        self.assertGreater(len(log), 1_000_000)

    def test_e2e_counts_include_skips_but_not_container_logs(self):
        source = "print('  ok   first\\n  FAIL second\\n  skip unsupported\\nproxy-1 |   ok   unrelated'); exit(7)"
        output, _ = self.run_check(source, code=7)
        self.assertIn("E2E: 1 passed, 1 failed, 1 skipped", output)
        self.assertIn("FAIL second", output)

    def test_e2e_counts_name_the_checks_passed_on_a_second_try(self):
        source = "print('  ok   first\\n  ok   udp (second try: sing-box lost the first packet)')"
        output, _ = self.run_check(source)
        self.assertIn("E2E: 2 passed (1 on a second try), 0 failed, 0 skipped", output)

    def test_verbose_streams_output_and_still_retains_log(self):
        output, log = self.run_check("print('verbose payload')", "--verbose")
        self.assertIn("verbose payload", output)
        self.assertIn(b"verbose payload", log)
        self.assertIn("No recognized test summary", output)

    def test_successful_suite_does_not_hide_later_build_failure(self):
        output, _ = self.run_check(
            "print('test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.1s'); "
            "print('error[E0308]: next crate did not compile'); exit(101)", code=101,
        )
        self.assertIn("FAIL exit=101", output)
        self.assertIn("3 passed", output)
        self.assertIn("next crate did not compile", output)

    def test_missing_executable_and_existing_log_are_not_silent(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "check.log"
            result = subprocess.run([sys.executable, str(RUNNER), "--log", str(log), "--",
                                     str(Path(directory) / "missing")], capture_output=True, text=True)
            self.assertEqual(result.returncode, 127)
            self.assertIn("cannot execute", result.stdout)
            saved = log.read_bytes()
            result = subprocess.run([sys.executable, str(RUNNER), "--log", str(log), "--",
                                     sys.executable, "-c", "pass"], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(log.read_bytes(), saved)

    def test_cargo_commands_prune_old_build_dirs_unless_disabled_or_locked(self):
        with tempfile.TemporaryDirectory() as directory:
            cargo = Path(directory) / "cargo"
            cargo.write_text("#!/bin/sh\n")
            cargo.chmod(0o755)
            target = Path(directory) / "target"
            package = target / "debug" / "build" / "pkg"
            lock = target / "debug" / ".cargo-lock"
            env = os.environ.copy()
            env["PATH"] = directory + os.pathsep + env["PATH"]
            env["CARGO_TARGET_DIR"] = str(target)

            def prepare(recent=False):
                shutil.rmtree(package, ignore_errors=True)
                for index in range(10):
                    (package / f"h{index}").mkdir(parents=True)
                    if not recent:
                        os.utime(package / f"h{index}", (1000 + index, 1000 + index))
                lock.touch()

            def run(disabled):
                env["OURS_SWEEP"] = "0" if disabled else "1"
                result = subprocess.run([sys.executable, str(RUNNER), "--", "cargo", "test"], env=env,
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                Path(re.findall(r"^log: (.+)$", result.stdout, re.MULTILINE)[0]).unlink()
                return sorted(d.name for d in package.iterdir())

            prepare()
            self.assertEqual(run(True), sorted(f"h{i}" for i in range(10)))
            with lock.open("a") as held:
                fcntl.flock(held, fcntl.LOCK_EX)
                self.assertEqual(run(False), sorted(f"h{i}" for i in range(10)))
            self.assertEqual(run(False), sorted(f"h{i}" for i in range(2, 10)))
            prepare(recent=True)
            self.assertEqual(run(False), sorted(f"h{i}" for i in range(10)))

    def test_e2e_entrypoint_reports_setup_failure_without_docker(self):
        with tempfile.TemporaryDirectory() as directory:
            sudo = Path(directory) / "sudo"
            sudo.write_text("#!/bin/sh\necho 'mock setup failed' >&2\nexit 37\n")
            sudo.chmod(0o755)
            env = os.environ.copy()
            env.pop("OURS_TEST_REPORT_ACTIVE", None)
            env["PATH"] = directory + os.pathsep + env["PATH"]
            # No module looks loaded, so the script stops at sudo whatever this machine has.
            env["OURS_SYS_MODULE"] = directory
            result = subprocess.run([str(E2E), "socks"], env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 37, result.stdout + result.stderr)
            self.assertIn("FAIL exit=37", result.stdout)
            self.assertIn("mock setup failed", result.stdout)
            paths = re.findall(r"^log: (.+)$", result.stdout, re.MULTILINE)
            self.assertTrue(paths)
            log = Path(paths[0])
            self.assertIn("mock setup failed", log.read_text())
            log.unlink()

    def test_e2e_rejects_an_unknown_scenario_before_any_setup(self):
        with tempfile.TemporaryDirectory() as directory:
            for tool in ("sudo", "cargo", "docker"):
                (Path(directory) / tool).write_text(f"#!/bin/sh\necho 'ran {tool}' >&2\nexit 37\n")
                (Path(directory) / tool).chmod(0o755)
            env = os.environ.copy()
            env.pop("OURS_TEST_REPORT_ACTIVE", None)
            env["PATH"] = directory + os.pathsep + env["PATH"]
            env["OURS_SYS_MODULE"] = directory
            result = subprocess.run([str(E2E), "socks", "no-such-scenario"], env=env,
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("no scenario no-such-scenario", result.stdout)
            self.assertNotIn("ran ", result.stdout)
            for path in re.findall(r"^log: (.+)$", result.stdout, re.MULTILINE):
                Path(path).unlink(missing_ok=True)

    def test_sigterm_reaches_child_and_returns_143(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ready, stopped = root / "ready", root / "stopped"
            source = """import pathlib, signal, sys, time
ready, stopped = map(pathlib.Path, sys.argv[1:])
def stop(*_):
    stopped.write_text('yes')
    sys.exit(0)
signal.signal(signal.SIGTERM, stop)
ready.write_text('yes')
time.sleep(30)
"""
            proc = subprocess.Popen([sys.executable, str(RUNNER), "--log", str(root / "run.log"),
                                     "--", sys.executable, "-c", source, str(ready), str(stopped)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                deadline = time.monotonic() + 5
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(ready.exists(), "child did not start")
                proc.send_signal(signal.SIGTERM)
                stdout, stderr = proc.communicate(timeout=5)
                self.assertEqual(proc.returncode, 143, stdout + stderr)
                self.assertTrue(stopped.exists(), "child did not receive SIGTERM")
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.communicate()


if __name__ == "__main__":
    unittest.main()
