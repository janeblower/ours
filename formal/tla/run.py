#!/usr/bin/env python3
"""Check the TLA+ models of this directory with tla-checker (https://github.com/fabracht/tla-rs).

A model has to hold as its .cfg sets it, and to break the property named below with each fault put
in. So a model that no longer sees its faults fails the run, and so does an action nothing reaches.

    formal/tla/run.py            # needs `tla` on PATH, or its path in $TLA
    formal/tla/run.py Reload     # the models named
"""
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
TLA = os.environ.get("TLA", "tla")
# Constants set over the .cfg and the property they break, None when the model still holds.
RUNS = {
    "H2Windows": [
        ("", None),
        ("Direct={2}", None),
        ("Direct={1,2} Conn=8 Total=7 Alone=2", None),
        ("GrantWithinWindow=FALSE", "InvNoStarvation"),
        ("CreditOnReceipt=FALSE", "InvNoStarvation"),
    ],
    "Reload": [
        ("", None),
        ("LoopChecksAccess=FALSE", "Decided"),
        ("CommitChecksAccess=FALSE", "InvRevoked"),
        ("CommitChecksRouting=FALSE", "InvJudged"),
        ("CommitChecksRules=FALSE", "InvJudged"),
        ("RevokeBeforeSweep=FALSE", "InvRevoked"),
        ("UpdateChecksRouting=FALSE", "InvJudged"),
    ],
    "HalfClose": [
        ("", None),
        ("TimerCompares=FALSE", "InvSettingsStand"),
        ("TimerRuns=FALSE", "Ends"),
        ("SettingsEndShut=FALSE", "Ends"),
        ("FinFirst=FALSE", "ServerHears"),
    ],
}


def actions(spec):
    """The definitions of `spec` that are a step: those say what they leave unchanged."""
    names, name = set(), None
    for line in spec.splitlines():
        if definition := re.match(r"(\w+)(\(.*?\))? ==", line):
            name = definition[1]
        if "UNCHANGED" in line:
            names.add(name)
    return names


def check(model, constants, breaks, graph):
    """Whether the run went as it has to; `graph` gets the states and the actions between them."""
    command = [TLA, f"{model}.tla", *(arg for value in constants.split() for arg in ("-c", value))]
    run = subprocess.run([*command, "--json", "--export-dot", graph, "--dot-mode", "full"],
                         cwd=HERE, capture_output=True, text=True)
    try:
        verdict = json.loads(run.stdout)
    except ValueError:
        verdict = {"status": f"exit status {run.returncode}: {run.stderr or run.stdout}"}
    broken = verdict.get("invariant_name") or verdict.get("property")
    passed = broken == breaks if breaks else verdict["status"] == "ok" and run.returncode == 0
    stats = verdict.get("stats", {})
    print(f"{'ok' if passed else 'FAILED':7}{model} {constants or 'as it is'}:",
          f"breaks {broken}" if broken else verdict["status"].replace("ok", "holds"),
          f"({stats.get('states_explored')} states, {stats.get('elapsed_secs')} s)", flush=True)
    if not passed:
        print(f"       expected {f'to break {breaks}' if breaks else 'to hold'};",
              f"to see the trace: cd {HERE} && {shlex.join(command)}")
    return passed


def main():
    passed = True
    for model in sys.argv[1:] or RUNS:
        reached = set()
        for constants, breaks in RUNS[model]:
            with tempfile.TemporaryDirectory() as directory:
                graph = Path(directory, "graph.dot")
                passed &= check(model, constants, breaks, graph)
                if graph.exists():
                    reached.update(re.findall(r'-> \w+ \[label="(\w+)', graph.read_text()))
        for action in sorted(actions((HERE / f"{model}.tla").read_text()) - reached):
            print(f"FAILED {model}: no run reaches {action}")
            passed = False
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
