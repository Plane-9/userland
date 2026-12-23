#!/usr/bin/env bash
# Build every userland binary.
#
#   ./build.sh [build-dir]    # default: ./build in the current directory
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="$(realpath -m "${1:-build}")"

export PLANE9_PREFIX="${PLANE9_PREFIX:-$HOME/.local/plane9}"
export PATH="$PLANE9_PREFIX/bin:$PATH"

duplicates="$(cd "$root" && ls -d c/programs/*/ rust/programs/*/ 2>/dev/null |
    xargs -rn1 basename | sort | uniq -d)"
if [ -n "$duplicates" ]; then
    echo "program names used twice: $duplicates" >&2
    exit 1
fi

mkdir -p "$out"
"$root/c/build.sh" "$out"
"$root/rust/build.sh" "$out"
echo "binaries are in $out"
