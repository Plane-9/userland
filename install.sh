#!/usr/bin/env bash
# Build every program and stage it for the disk image and the ramdisk of the kernel.
#
#   ./install.sh [kernel-dir]    # default: ../kernel
#
# Programs go to target/userbin and their <name>.toml services to target/services.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
kernel="${1:-$root/../kernel}"
[ -d "$kernel" ] || { echo "not a directory: $kernel" >&2; exit 1; }
target="$(realpath -m "$kernel/target")"

"$root/build.sh" "$target/userbin"

rm -rf "$target/services"
mkdir -p "$target/services"
for dir in "$root"/c/programs/*/ "$root"/rust/programs/*/; do
    service="$dir$(basename "$dir").toml"
    if [ -f "$service" ]; then
        cp "$service" "$target/services/"
    fi
done
echo "services are in $target/services"
