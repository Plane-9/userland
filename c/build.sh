#!/usr/bin/env bash
# Build each directory of programs/ into a binary of the same name, from its .c files or
# with its own build.sh if it has one.
#
#   c/build.sh <build-dir>
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="$(realpath -m "${1:?usage: $0 <build-dir>}")"
cc="${PLANE9_PREFIX:-$HOME/.local/plane9}/bin/x86_64-unknown-plane9-gcc"
[ -x "$cc" ] || { echo "$cc not found: run libc/toolchain/setup.sh" >&2; exit 1; }

mkdir -p "$out"
shopt -s nullglob
for dir in "$root"/programs/*/; do
    name="$(basename "$dir")"
    echo "cc $name"
    if [ -x "$dir/build.sh" ]; then
        "$dir/build.sh" "$out/$name" "$root/target/$name"
        continue
    fi
    "$cc" -std=c11 -O2 -Wall -Wextra "$dir"*.c -o "$out/$name"
done
