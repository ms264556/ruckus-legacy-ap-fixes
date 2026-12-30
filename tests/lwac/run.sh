#!/bin/sh
#
# run.sh - the unit tests of rmc-radiusd's lwac role, linked with the objects of the build and run under qemu.
#
# Usage: KEEP_WORK=1 ARCH=mips scripts/build-radiusd.sh, then tests/lwac/run.sh mips [arm] [ppc]
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC=$HERE/../../src/radiusd/lwac

for arch in "$@"; do
    work=/tmp/rmc-radiusd-build-$arch
    host=$(ls -d "$work"/hostapd-2.*/hostapd)
    wolf=$(ls -d "$work"/wolfssl-*-stable)
    flags=$(grep -m1 'lwac_crypto\.o' "$work/hostapd-make.log" | tr ' ' '\n' | grep -E '^-[DIO]|^-f' | tr '\n' ' ')
    objects=$(find "$work"/hostapd-2.*/build -name '*.o' | grep -v '/main\.o\|test_lwac')
    export ZIG_GLOBAL_CACHE_DIR="$work/zig-cache" ZIG_LOCAL_CACHE_DIR="$work/zig-cache"
    # shellcheck disable=SC2086
    (cd "$host" && "$work/zig-cc" $flags -UNDEBUG -I"$SRC" -static -o "$work/test_lwac" "$SRC/test_lwac.c" $objects \
        -L"$wolf/src/.libs" -lwolfssl -Wl,--gc-sections)
    if "qemu-$arch" "$work/test_lwac" > "$work/test_lwac.log" 2>&1; then
        echo "$arch: $(grep PASSED "$work/test_lwac.log")"
    else
        cat "$work/test_lwac.log"
        exit 1
    fi
done
