#!/bin/sh
#
# run.sh - tests the guest-page part of the MIPS module under qemu.
#
# Usage: tests/guest-page/run.sh
# Needs gcc-mips-linux-gnu, libc6-dev-mips-cross and qemu-user.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD=$(mktemp -d)
trap 'rm -rf "$BUILD"' EXIT

mips-linux-gnu-gcc -mips32r2 -O2 -static -fno-strict-aliasing \
    "-DMODULE=\"$HERE/../../src/mips/wlanpatch.c\"" -o "$BUILD/test" "$HERE/test.c"
qemu-mips "$BUILD/test" "$@"
