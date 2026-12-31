#!/bin/sh
#
# run.sh - tests the receive-rate reader (src/common/rxrate.c) on the build host: the MIPS rules for a receive status.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD=$(mktemp -d)
trap 'rm -rf "$BUILD"' EXIT
# The reader compiles as for MIPS; the PowerPC part needs that driver.
${CC:-gcc} -O1 -w -D__mips__ -U__powerpc__ -o "$BUILD/test" "$HERE/test.c"
"$BUILD/test"
