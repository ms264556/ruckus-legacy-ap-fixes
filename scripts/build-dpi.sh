#!/bin/sh
#
# build-dpi.sh - builds rmc_dpi-mips.ko and the program rmc-traffic-mips (src/dpi, docs/dpi.md).
#
# Usage: ./scripts/build-dpi.sh [module|program]...      (default: both; output: out/dpi/)
#   module:  mips-linux-gnu-gcc and -ld, as scripts/build.sh
#   program: Zig, pinned by version and SHA-256 as in build-urlfilter.sh; ZIG=/path/to/zig uses an unpacked 0.14.1, and
#            DOWNLOADS=<dir> keeps the downloaded tarball
set -eu

BASE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${OUT:-$BASE/out/dpi}
CROSS=${CROSS:-mips-linux-gnu-}
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0} LC_ALL=C TZ=UTC
WORK=$(mktemp -d "${TMPDIR:-/tmp}/dpi.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT"
[ $# -gt 0 ] || set -- module program

ZIG_VERSION=0.14.1
get_zig() {
    [ -z "${ZIG:-}" ] || return 0
    case "$(uname -m)" in
        x86_64)  host=x86_64-linux;  sha=24aeeec8af16c381934a6cd7d95c807a8cb2cf7df9fa40d359aa884195c4716c ;;
        aarch64) host=aarch64-linux; sha=f7a654acc967864f7a050ddacfaa778c7504a0eca8d2b678839c21eea47c992b ;;
        *) echo "error: no pinned Zig for build host $(uname -m)" >&2; exit 1 ;;
    esac
    dl=${DOWNLOADS:-$WORK/dl}; f=zig-$host-$ZIG_VERSION.tar.xz
    mkdir -p "$dl"
    [ -f "$dl/$f" ] || curl -sSfL --retry 5 --retry-all-errors -o "$dl/$f" "https://ziglang.org/download/$ZIG_VERSION/$f"
    echo "$sha  $dl/$f" | sha256sum -c - >/dev/null || { echo "error: $f does not match its pinned SHA-256" >&2; exit 1; }
    tar -C "$WORK" -xJf "$dl/$f"
    ZIG=$WORK/zig-$host-$ZIG_VERSION/zig
}

for what; do
    case "$what" in
    module)
        CFLAGS="-O2 -Wall -Wextra -Werror -mabi=32 -march=mips32r2 -EB -mno-abicalls -mlong-calls -fno-pic -G0 -msoft-float \
            -fno-stack-protector -ffreestanding -fno-builtin -fno-tree-loop-distribute-patterns -fno-strict-aliasing \
            -fno-unwind-tables -fno-asynchronous-unwind-tables"
        for f in rmc_dpi_mod rmc_dpi_stub; do ${CROSS}gcc -c $CFLAGS -o "$WORK/$f.o" "$BASE/src/dpi/$f.c"; done
        ${CROSS}ld -r -o "$OUT/rmc_dpi-mips.ko" "$WORK/rmc_dpi_stub.o" "$WORK/rmc_dpi_mod.o"
        ${CROSS}strip --strip-debug "$OUT/rmc_dpi-mips.ko"
        ;;
    program)
        get_zig
        export ZIG_GLOBAL_CACHE_DIR=${ZIG_GLOBAL_CACHE_DIR:-$WORK/zig-cache} ZIG_LOCAL_CACHE_DIR=$WORK/zig-cache
        "$ZIG" cc -target mips-linux-musleabi -mcpu=mips32r2+soft_float -std=c11 -D_GNU_SOURCE -Os -Wall -Wextra -Werror \
            -ffunction-sections -fdata-sections -static -Wl,--gc-sections -s -o "$OUT/rmc-traffic-mips" "$BASE/src/dpi/rmc-dpi.c" "$BASE/src/dpi/rmc-names.c" "$BASE/src/dpi/rmc-keep.c"
        ;;
    *) echo "error: unknown part $what" >&2; exit 1 ;;
    esac
done
for f in rmc_dpi-mips.ko rmc-traffic-mips; do [ ! -f "$OUT/$f" ] || echo "built $OUT/$f ($(sha256sum "$OUT/$f" | awk '{print $1}'))"; done
