#!/bin/sh
#
# run.sh - tests of src/dpi: the module against a stand-in for the kernel (it is 32-bit code: needs qemu-mips and
# mips-linux-gnu-gcc with its libc, or ZIG=/path/to/zig), and the program on this host, with the address sanitizer.
#
# Usage: tests/dpi/run.sh
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"
${CC:-cc} -std=c11 -D_GNU_SOURCE -g -O1 -fsanitize=address,undefined -Wall -Wextra -Werror -Wno-unused-function -Wno-unused-variable \
    -o prog "$HERE/test_prog.c" "$HERE/../../src/dpi/rmc-names.c" "$HERE/../../src/dpi/rmc-keep.c"
echo "program:"; ./prog
${CC:-cc} -std=c11 -D_GNU_SOURCE -g -O1 -fsanitize=address,undefined -Wall -Wextra -Werror -o keep "$HERE/test_keep.c" "$HERE/../../src/urlfilter/rmc-filter.c"
echo "kept list:"; ./keep
[ -z "${KEEP:-}" ] || cp dpi-test.report "$KEEP"
if [ -n "${ZIG:-}" ]; then
    mips="$ZIG cc -target mips-linux-musleabi -mcpu=mips32r2+soft_float -fno-sanitize=undefined"
else
    mips="mips-linux-gnu-gcc -mabi=32 -march=mips32r2"
fi
if command -v qemu-mips > /dev/null && command -v "${mips%% *}" > /dev/null; then
    $mips -fno-builtin -static -O1 -Wall -Wextra -Wno-unused-function -o mod "$HERE/test_mod.c"
    echo "module:"; qemu-mips ./mod
elif [ -n "${CI:-}" ]; then
    echo "error: no MIPS compiler or qemu-mips to test the module with" >&2; exit 1
else
    echo "module: not tested, no MIPS compiler or qemu-mips"
fi
