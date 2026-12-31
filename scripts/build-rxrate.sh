#!/bin/sh
#
# build-rxrate.sh - builds rmc_rxrate-<arch>.ko from src/common/rxrate.c (the receive rate of each station).
#
# Usage: ./scripts/build-rxrate.sh [mips|ppc]...       (default: both; output: out/rxrate/)
# Needs <arch>-linux-gnu-gcc and -ld, as scripts/build.sh.
set -eu

BASE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${OUT:-$BASE/out/rxrate}
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0} LC_ALL=C TZ=UTC
WORK=$(mktemp -d "${TMPDIR:-/tmp}/rxrate.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT"
[ $# -gt 0 ] || set -- mips ppc

for arch; do
    case "$arch" in
        mips) cross=mips-linux-gnu-; flags="-mabi=32 -march=mips32r2 -EB -mno-abicalls -mlong-calls" ;;
        ppc)  cross=powerpc-linux-gnu-; flags="-mcpu=powerpc -msoft-float -msdata=none" ;;
        *) echo "error: unknown arch $arch (expected mips|ppc)" >&2; exit 1 ;;
    esac
    ${cross}gcc -c -O2 -Wall -Wno-unused-parameter -Wno-incompatible-pointer-types $flags -G0 -fno-pic -fno-stack-protector \
        -ffreestanding -fno-tree-loop-distribute-patterns -fno-unwind-tables -fno-asynchronous-unwind-tables \
        -o "$WORK/rx-$arch.o" "$BASE/src/common/rxrate.c"
    ${cross}ld -r -o "$OUT/rmc_rxrate-$arch.ko" "$WORK/rx-$arch.o"
    echo "built $OUT/rmc_rxrate-$arch.ko ($(sha256sum "$OUT/rmc_rxrate-$arch.ko" | awk '{print $1}'))"
done
