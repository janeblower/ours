#!/usr/bin/env bash
# Takes corpora that earlier runs packed (fuzz-corpus.tgz archives anywhere under a directory)
# into fuzz/corpus/<target> of the fuzz crates a file lists. An archive is an artifact a run of
# this repository uploaded: it is unpacked aside, and only its regular files are copied.
#
#   tests/fuzz_corpus.sh <crates-file> <directory>
set -euo pipefail

crates=$1
archives=$2
unpacked=$(mktemp -d)
trap 'rm -rf "$unpacked"' EXIT

n=0
while IFS= read -r -d '' archive; do
	n=$((n + 1))
	mkdir "$unpacked/$n"
	tar -xzf "$archive" -C "$unpacked/$n" --no-same-owner --no-same-permissions
	for fuzz in $(cat "$crates"); do
		for dir in "$unpacked/$n/$fuzz/corpus"/*/; do
			[ -d "$dir" ] && [ ! -L "${dir%/}" ] || continue
			target=$(basename "$dir")
			mkdir -p "$fuzz/corpus/$target"
			find "$dir" -maxdepth 1 -type f -exec cp -t "$fuzz/corpus/$target" {} +
		done
	done
done < <(find "$archives" -name '*.tgz' -type f -print0)
echo "$n corpus archives taken"
