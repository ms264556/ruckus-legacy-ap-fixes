#!/bin/sh
#
# build-ftbridge.sh - build a static rmc-ftbridge-<arch> (src/ftbridge) for
# SmartZone APs (3.6.2 to 7.x) to bridge 802.11r fast-roaming keys between
# SZ hostapd/ftroamd and ZD/Unleashed APs speaking RFT1 (UDP 12239).
#
# Usage: ARCH=arm|mips|ppc ./scripts/build-ftbridge.sh
#   output: out/ftbridge/rmc-ftbridge-<arch>
#        ZIG=/path/to/zig to use an already unpacked Zig 0.14.1;
#        DOWNLOADS=<dir> to keep the downloaded tarball.
set -eu

ARCH=${ARCH:?set ARCH=arm|mips|ppc}
BASE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${OUT:-$BASE/out/ftbridge}

ZIG_VERSION=0.14.1
case "$(uname -m)" in
    x86_64)  ZIG_HOST=x86_64-linux;  ZIG_SHA256=24aeeec8af16c381934a6cd7d95c807a8cb2cf7df9fa40d359aa884195c4716c ;;
    aarch64) ZIG_HOST=aarch64-linux; ZIG_SHA256=f7a654acc967864f7a050ddacfaa778c7504a0eca8d2b678839c21eea47c992b ;;
    *) echo "error: no pinned Zig for build host $(uname -m)" >&2; exit 1 ;;
esac
ZIG_URL=https://ziglang.org/download/$ZIG_VERSION/zig-$ZIG_HOST-$ZIG_VERSION.tar.xz

case "$ARCH" in
    arm)  TARGET=arm-linux-musleabi;     MCPU=generic+v7a ;;
    mips) TARGET=mips-linux-musleabi;    MCPU=mips32r2+soft_float ;;
    ppc)  TARGET=powerpc-linux-musleabi; MCPU=440-isel ;;
    *) echo "error: unknown ARCH=$ARCH (expected arm|mips|ppc)" >&2; exit 1 ;;
esac

WORK=$(mktemp -d "${TMPDIR:-/tmp}/ftbridge-$ARCH.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
DL=${DOWNLOADS:-$WORK/dl}
mkdir -p "$DL" "$OUT"

if [ -z "${ZIG:-}" ]; then
    f=zig-$ZIG_HOST-$ZIG_VERSION.tar.xz
    [ -f "$DL/$f" ] || curl -sSfL --retry 5 --retry-all-errors -o "$DL/$f" "$ZIG_URL"
    echo "$ZIG_SHA256  $DL/$f" | sha256sum -c - >/dev/null || { echo "error: $f does not match its pinned SHA-256" >&2; rm -f "$DL/$f"; exit 1; }
    tar -C "$WORK" -xJf "$DL/$f"
    ZIG=$WORK/zig-$ZIG_HOST-$ZIG_VERSION/zig
fi
export ZIG_GLOBAL_CACHE_DIR=$WORK/zig-cache ZIG_LOCAL_CACHE_DIR=$WORK/zig-cache

cd "$BASE/src/ftbridge"
"$ZIG" cc -target $TARGET -mcpu=$MCPU -Os -Wall -Wextra -Werror -static -ffunction-sections -fdata-sections -Wl,--gc-sections -s \
    -o "$OUT/rmc-ftbridge-$ARCH" rmc-ftbridge.c ftbridge_crypto.c
ls -l "$OUT/rmc-ftbridge-$ARCH"
