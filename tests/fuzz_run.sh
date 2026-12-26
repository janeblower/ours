#!/usr/bin/env bash
# Runs the targets of the fuzz crates a file lists (a directory a line, as tests/fuzz_affected.py
# prints them; followed by targets, only those): each once over its saved inputs, the past failures
# and the seeds; given seconds, each is then fuzzed that long, keeping what it finds in fuzz/corpus.
# A target that fails does not stop the others: they are listed at the end, which then fails.
#
#   tests/fuzz_run.sh <crates-file> <target-dir> [seconds]
#
# FUZZ_TOOLCHAIN names the nightly (default: nightly).
set -euo pipefail

crates=$1
target_dir=$2
seconds=${3:-0}
toolchain=${FUZZ_TOOLCHAIN:-nightly}
root=$(git rev-parse --show-toplevel)
empty=$(mktemp -d)
# libFuzzer's default allows an input 20 minutes: a slow one would only end the run, not fail it.
limits=(-timeout=10 -rss_limit_mb=2048)
failed=()
started=$(mktemp)
# File times are as coarse as a clock tick: an input kept within the same one is not newer.
touch -d '1 second ago' "$started"

# Notes the failure of $target of $fuzz with the inputs libFuzzer kept for it.
note() {
	local kept
	kept=$(find "fuzz/artifacts/$target" -type f -newer "$started" -printf ' %f' 2>/dev/null || true)
	failed+=("$fuzz $target:${kept:- no input kept, see the log}")
}

while read -r fuzz only <&3; do
	cd "$root/$(dirname "$fuzz")"
	# A fuzz crate is outside the workspace: started from the workspace's lock, it resolves the
	# dependencies they share to the versions the binary is built with, not to the newest.
	cp "$root/Cargo.lock" fuzz/Cargo.lock
	targets=${only:-$(cargo +"$toolchain" fuzz list)}
	for target in $targets; do
		inputs=()
		if [ -d "fuzz/regressions/$target" ]; then inputs+=("fuzz/regressions/$target"); fi
		if [ -d "fuzz/seeds/$target" ]; then inputs+=("fuzz/seeds/$target"); fi
		# A target without saved inputs still starts once, on an empty one.
		if [ ${#inputs[@]} -eq 0 ]; then inputs=("$empty"); fi
		cargo +"$toolchain" fuzz run --target-dir "$target_dir" "$target" "${inputs[@]}" -- -runs=0 "${limits[@]}" || {
			note
			continue
		}
		if [ "$seconds" -gt 0 ]; then
			mkdir -p "fuzz/corpus/$target"
			dirs=("fuzz/corpus/$target")
			opts=(-max_total_time="$seconds" "${limits[@]}")
			if [ -d "fuzz/seeds/$target" ]; then dirs+=("fuzz/seeds/$target"); fi
			if [ -f "fuzz/$target.dict" ]; then opts+=("-dict=fuzz/$target.dict"); fi
			cargo +"$toolchain" fuzz run --target-dir "$target_dir" "$target" "${dirs[@]}" -- "${opts[@]}" || note
		fi
	done
done 3<"$crates"

if [ ${#failed[@]} -gt 0 ]; then
	{
		echo "Failed fuzz targets: ${#failed[@]}"
		echo
		printf -- '- %s\n' "${failed[@]}"
	} | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}" >&2
	exit 1
fi
