#!/bin/sh
#
# run.sh - tests the listed-wifi rule of every module under qemu.
#
# Usage: tests/listed-wifi/run.sh [arch...]       (default: mips ppc arm arm44)
# Needs the cross compilers of scripts/build.sh with their C libraries
# (libc6-dev-<arch>-cross) and qemu-user.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD=$(mktemp -d)
trap 'rm -rf "$BUILD"' EXIT

[ $# -gt 0 ] || set -- mips ppc arm arm44
for arch in "$@"; do
    case "$arch" in
        mips) cc="mips-linux-gnu-gcc -mips32r2"; qemu=qemu-mips ;;
        ppc)  cc=powerpc-linux-gnu-gcc; qemu=qemu-ppc ;;
        arm|arm44) cc="arm-linux-gnueabi-gcc -march=armv7-a -marm"; qemu=qemu-arm ;;
        *) echo "error: unknown arch $arch" >&2; exit 1 ;;
    esac
    [ "$arch" = arm44 ] || cc="$cc -DHAS_DRIVER"
    $cc -O2 -static -fno-strict-aliasing "-DMODULE=\"$HERE/../../src/$arch/wlanpatch.c\"" \
        -o "$BUILD/test-$arch" "$HERE/test.c"
    $qemu "$BUILD/test-$arch"
done
