#!/usr/bin/env python3
"""Run a check with a full log and a bounded Cargo/E2E summary (Python stdlib only)."""
import argparse
from collections import deque
import fcntl
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
RUST_RESULT = re.compile(
    r"^test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored;"
)
E2E_RESULT = re.compile(r"^  (ok|FAIL|skip)\b")
DIAGNOSTIC = re.compile(r"panicked at|^error(?:\[|:)|^  FAIL\b|^FAIL:|^ERROR:")
ROOT = Path(__file__).resolve().parents[1]
# Every rebuilt test binary gets a new hash and the old one stays behind; keep this many
# newest hashes per package.
KEEP_HASHES = 8
# A package with more targets than KEEP_HASHES has more live hashes: what was built within this
# long stays, or each run would rebuild what the last one pruned.
KEEP_SECONDS = 24 * 3600
LOCK_NAMES = (".cargo-lock", ".cargo-build-lock")


def summarize(path):
    """Read a log incrementally; keep counts and at most 40 diagnostic lines."""
    rust = [0, 0, 0]
    e2e = [0, 0, 0]
    retried = 0
    suites = 0
    e2e_seen = False
    failures = []
    detail = []
    tail = deque(maxlen=12)
    remaining = 0
    with path.open(errors="replace") as source:
        for raw in source:
            line = ANSI.sub("", raw.rstrip())
            tail.append(line[:500])
            match = RUST_RESULT.match(line)
            if match:
                suites += 1
                for index, number in enumerate(match.groups()):
                    rust[index] += int(number)
            match = E2E_RESULT.match(line)
            if match:
                e2e_seen = True
                e2e[{"ok": 0, "FAIL": 1, "skip": 2}[match[1]]] += 1
                retried += "(second try:" in line
            if (line.startswith("test ") and line.endswith(" ... FAILED")) or line.startswith("  FAIL"):
                if len(failures) < 10:
                    failures.append(line[:500])
            if DIAGNOSTIC.search(line):
                remaining = 6
            if remaining and len(detail) < 28:
                detail.append(line[:500])
                remaining -= 1
    counts = []
    if suites:
        counts.append(f"tests: {rust[0]} passed, {rust[1]} failed, {rust[2]} ignored ({suites} suites)")
    if e2e_seen:
        counts.append(f"E2E: {e2e[0]} passed ({retried} on a second try), {e2e[1]} failed, {e2e[2]} skipped"
                      if retried else f"E2E: {e2e[0]} passed, {e2e[1]} failed, {e2e[2]} skipped")
    return counts, failures + (detail or list(tail)), rust[1] + e2e[1]


def prune_profile(profile):
    """Returns the number of dirs removed, or 0 when a build holds the profile's lock."""
    locks = []
    try:
        for name in LOCK_NAMES:
            if (profile / name).exists():
                locks.append((profile / name).open("a"))
                fcntl.flock(locks[-1], fcntl.LOCK_EX | fcntl.LOCK_NB)
        removed = 0
        for package in (profile / "build").iterdir():
            if not package.is_dir():
                continue
            hashes = sorted((d for d in package.iterdir() if d.is_dir()),
                            key=lambda d: d.stat().st_mtime, reverse=True)
            recent = time.time() - KEEP_SECONDS
            for old in hashes[KEEP_HASHES:]:
                if old.stat().st_mtime > recent:
                    continue
                shutil.rmtree(old, ignore_errors=True)
                removed += 1
        return removed
    except OSError:
        return 0
    finally:
        for lock in locks:
            lock.close()


def prune(command, path):
    """Drops old build/<pkg>/<hash> dirs; OURS_SWEEP=0 keeps them."""
    if Path(command[0]).name != "cargo" or os.environ.get("OURS_SWEEP") == "0":
        return
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    removed = sum(prune_profile(build.parent) for build in target.glob("*/build"))
    message = f"prune: removed {removed} old build dirs"
    with path.open("ab") as log:
        log.write(f"{message}\n".encode())
    print(message, flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verbose", action="store_true", help="also stream the full command output")
    parser.add_argument("--log", type=Path, help="new log file; existing files are never overwritten")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="-- command [arguments...]")
    args = parser.parse_args(argv)
    command = args.command
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        parser.error("a command is required after --")
    try:
        if args.log:
            path = args.log.resolve()
            log = path.open("xb")
        else:
            fd, name = tempfile.mkstemp(prefix="ours-check-", suffix=".log", dir="/tmp")
            path = Path(name)
            log = os.fdopen(fd, "wb")
    except OSError as error:
        parser.exit(2, f"log: {error}\n")

    started = time.monotonic()
    label = shlex.join(command).replace("\n", "\\n")
    if len(label) > 240:
        label = label[:237] + "..."
    print(f"RUN {label}\nlog: {path}", flush=True)
    env = os.environ.copy()
    env["OURS_TEST_REPORT_ACTIVE"] = "1"
    env.setdefault("CARGO_TERM_COLOR", "never")
    # `ours_testkit::skip_unless` notes there each test that returned early, which libtest
    # would count as passed.
    skips = path.with_name(path.name + ".skips")
    env["OURS_SKIP_LOG"] = str(skips)
    proc = None
    interrupted = None

    def forward(signum, _frame):
        nonlocal interrupted
        interrupted = signum
        if proc is not None:
            try:
                os.killpg(proc.pid, signum)
            except ProcessLookupError:
                pass

    handlers = {sig: signal.signal(sig, forward) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        with log:
            try:
                proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        env=env, start_new_session=True)
            except OSError as error:
                log.write(f"error: cannot execute {command[0]}: {error}\n".encode())
                code = 127 if isinstance(error, FileNotFoundError) else 126
            else:
                if interrupted is not None:
                    forward(interrupted, None)
                with proc.stdout:
                    while chunk := proc.stdout.read1(65536):
                        log.write(chunk)
                        log.flush()
                        if args.verbose:
                            sys.stdout.buffer.write(chunk)
                            sys.stdout.buffer.flush()
                code = proc.wait()
                code = 128 + (-code) if code < 0 else code
        if interrupted is not None:
            code = 128 + interrupted
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)

    counts, diagnostic, failed = summarize(path)
    if skips.exists():
        skipped = skips.read_text(errors="replace").splitlines()
        skips.unlink()
        with path.open("ab") as log:
            log.writelines(f"skipped: {line}\n".encode() for line in skipped)
        counts.append(f"{len(skipped)} skipped for a missing capability (listed in the log)")
    status = "FAIL" if code or failed else "PASS"
    print(f"{status} exit={code} elapsed={time.monotonic() - started:.2f}s")
    print("; ".join(counts) if counts else "No recognized test summary.")
    if (code or failed) and not args.verbose:
        print("Diagnostic excerpt (up to 40 lines; full output in log):")
        for line in diagnostic[:40]:
            print(line)
    print(f"log: {path}")
    if interrupted is None:
        prune(command, path)
    return code


if __name__ == "__main__":
    sys.exit(main())
