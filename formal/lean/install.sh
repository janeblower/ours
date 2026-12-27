#!/usr/bin/env bash
# Install the pinned Lean, Charon and Aeneas (x86-64 Linux) into a directory, 4 GB, and the nightly Rust
# Charon reads the code with through rustup. Prints the directories to put on PATH.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "${1:?usage: install.sh <directory>}"
cd "$1"

lean=$(sed 's/.*:v//' "$here/lean-toolchain")
aeneas=$(sed -n 's/^rev = "\(.*\)"/\1/p' "$here/lakefile.toml")

fetch() { # url sha256
    curl -fsSL --retry 3 -o "${1##*/}" "$1"
    echo "$2  ${1##*/}" | sha256sum --check --quiet >&2
}
fetch "https://github.com/leanprover/lean4/releases/download/v$lean/lean-$lean-linux.tar.zst" \
    0a0a3208617e9eab92f1041efa83ad94d405e69d172fb654a62dbfa9fbc5313b
fetch "https://github.com/AeneasVerif/aeneas/releases/download/$aeneas/aeneas-linux-x86_64.tar.gz" \
    9f9bf5fd5270cb834074072b2468ae90a4c5a6d503c762293a419a928c2df59b

mkdir -p aeneas
tar -xf "lean-$lean-linux.tar.zst"
# The rest of the archive is the libraries for the provers, which Lake takes from git.
tar -xzf aeneas-linux-x86_64.tar.gz -C aeneas aeneas charon charon-driver rust-toolchain
rm ./*.tar.*

nightly=$(sed -n 's/^channel = "\(.*\)"/\1/p' aeneas/rust-toolchain)
rustup toolchain install "$nightly" --profile minimal \
    --component rustc-dev,llvm-tools,rust-src --no-self-update >&2

echo "$PWD/lean-$lean-linux/bin"
echo "$PWD/aeneas"
