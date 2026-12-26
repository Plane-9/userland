#!/usr/bin/env bash
# Download dash, check it, and build it. It is also installed as sh, next to the output.
#
#   build.sh <output> <work-dir>
set -euo pipefail

version=0.5.12
sha256=6a474ac46e8b0b32916c4c60df694c82058d3297d8b385b74508030ca4a8f28a
url="http://gondor.apana.org.au/~herbert/dash/files/dash-$version.tar.gz"

out="$(realpath -m "${1:?usage: $0 <output> <work-dir>}")"
work="$(realpath -m "${2:?usage: $0 <output> <work-dir>}")"
bin="${PLANE9_PREFIX:-$HOME/.local/plane9}/bin"
export PATH="$bin:$PATH"
archive="$work/dash-$version.tar.gz"
src="$work/dash-$version"

mkdir -p "$work"
if ! echo "$sha256  $archive" | sha256sum --check --status 2>/dev/null; then
    curl -fsSL -o "$archive" "$url"
    echo "$sha256  $archive" | sha256sum --check --quiet
fi

# Built from scratch, as make does not see changes in the libc.
rm -rf "$src"
tar -xzf "$archive" -C "$work"
cd "$src"
# A helper that runs here writes the table of signals, so it must see those of Plane 9.
mkdir host
grep -E '^#define (SIG[A-Z0-9]+|NSIG) +[0-9]+' "$bin/../sysroot/usr/include/signal.h" >host/signal.h
plane9-configure ./configure --quiet CFLAGS=-O2 CPPFLAGS=-DJOBS=0
make -s CPPFLAGS_FOR_BUILD="-I$src/host"
x86_64-unknown-plane9-strip -o "$out" src/dash
cp "$out" "$(dirname "$out")/sh"
