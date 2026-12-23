#!/usr/bin/env bash
# Takes the corpus of each fuzz crate a file lists into its fuzz/corpus/<target>, from the newest
# run of fuzz.yml on master that packed one for it: a shard that failed before packing, and a crate
# that moved to another shard, keep what an older run left. Only a scheduled or manual run gets
# there, which a pull request cannot start. An archive is unpacked aside, and only its regular
# files are copied. Needs GH_TOKEN with `actions: read`.
#
#   tests/fuzz_corpus.sh <crates-file>
set -euo pipefail

# Whole crates, whichever of their targets the lines name: what is packed again then misses none.
mapfile -t missing < <(cut -d" " -f1 "$1")
unpacked=$(mktemp -d)
trap 'rm -rf "$unpacked"' EXIT

# A failure to list or download ends the script: going on would leave the seeds in the place of a
# corpus that is there.
runs=$(gh run list --workflow fuzz.yml --branch master --status completed --limit 20 \
	--json databaseId --jq '.[].databaseId')
for run in $runs; do
	[ ${#missing[@]} -gt 0 ] || break
	packed=$(gh api "repos/{owner}/{repo}/actions/runs/$run/artifacts?per_page=100" \
		--jq '.artifacts[] | select(.expired | not) | .name | select(startswith("fuzz-corpus-"))')
	[ -n "$packed" ] || continue
	gh run download "$run" -p 'fuzz-corpus-*' -D "$unpacked/$run"
	while IFS= read -r -d '' archive; do
		mkdir "$archive.d"
		tar -xzf "$archive" -C "$archive.d" --no-same-owner --no-same-permissions
	done < <(find "$unpacked/$run" -name '*.tgz' -type f -print0)
	left=()
	for fuzz in "${missing[@]}"; do
		taken=
		for dir in "$unpacked/$run"/*/*.tgz.d/"$fuzz"/corpus/*/; do
			[ -d "$dir" ] && [ ! -L "${dir%/}" ] || continue
			target=$(basename "$dir")
			mkdir -p "$fuzz/corpus/$target"
			find "$dir" -maxdepth 1 -type f -exec cp -t "$fuzz/corpus/$target" {} +
			taken=1
		done
		if [ -n "$taken" ]; then echo "$fuzz: the corpus of run $run"; else left+=("$fuzz"); fi
	done
	missing=("${left[@]}")
	rm -rf "${unpacked:?}/$run"
done
for fuzz in "${missing[@]}"; do echo "$fuzz: no corpus, starting from the seeds"; done
