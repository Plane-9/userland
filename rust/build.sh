#!/usr/bin/env bash
# Build the workspace; each directory of programs/ is a binary of the same name.
#
#   rust/build.sh <build-dir>
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="$(realpath -m "${1:?usage: $0 <build-dir>}")"
cargo="${PLANE9_PREFIX:-$HOME/.local/plane9}/bin/plane9-cargo"
[ -x "$cargo" ] || { echo "$cargo not found: run libc/toolchain/rust/setup.sh" >&2; exit 1; }

export CARGO_TARGET_DIR="$root/target"
cd "$root"
"$cargo" build --release --workspace

mkdir -p "$out"
for dir in programs/*/; do
    name="$(basename "$dir")"
    cp "$CARGO_TARGET_DIR/x86_64-unknown-plane9/release/$name" "$out/$name"
done
