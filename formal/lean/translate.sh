#!/usr/bin/env bash
# Translate the proved Rust files into Generated/, with the tools of install.sh on PATH.
set -euo pipefail
cd "$(dirname "$0")/../.."
out=formal/lean
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

translate() { # name source
    charon rustc --preset=aeneas --sysroot default --dest-file "$work/$1.llbc" -- \
        --crate-type lib --crate-name "$1" --edition 2024 "$2"
    aeneas -backend lean -namespace "$1" -dest "$work" -subdir Generated "$work/$1.llbc"
    # Without the line numbers a comment added to the source does not make the translation stale.
    sed "s/^\( *Source: '[^']*'\), lines [0-9:-]*/\1/" "$work/Generated/${1^}.lean" > "$out/Generated/${1^}.lean"
}

translate replay libs/wireguard/src/replay.rs
translate window modules/protocols/shadowsocks/src/window.rs
