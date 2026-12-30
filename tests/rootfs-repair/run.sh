#!/bin/sh
#
# run.sh - tests rootfs-repair (src/rootfs-repair): null round trip, 4-byte
# corrections, the guards, and the verifier, on a small image built here.
#
# Usage: tests/rootfs-repair/run.sh [arm|wasm|host]  (default: arm, under qemu-arm;
#            wasm runs rootfs-repair.wasm through rootfs-repair.ts in Node 22.6 or later,
#            NODE=/path/to/node to choose one; distribution builds may lack TypeScript support)
#        STOCK_BL7=/path/R850_200.19.7.112.291.bl7 tests/rootfs-repair/run.sh
#            also runs every test on that stock image
#
# The tool is built first if out/rootfs-repair/rootfs-repair-<arch> is missing
# (scripts/build-rootfs-repair.sh). Several outputs are also checked by hostcheck.py,
# which unpacks both images with unsquashfs and compares every entry, and every
# re-encoded block by xz-embedded's decoder, the one the Linux kernel uses, when XZ_EMBEDDED names an
# unpacked xz-embedded source tree.
#
# WORKDIR names the scratch directory (default: the system temporary directory).
# A stock image with extended attributes needs one on ext4 or similar, not tmpfs.
#
# Needs python3, squashfs-tools and xz-utils, qemu-user for arm, node for wasm, and root (it
# re-runs itself with sudo): the image holds device nodes and foreign owners.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BASE=$(CDPATH= cd -- "$HERE/../.." && pwd)
ARCH=${1:-arm}
export LC_ALL=C

case "$ARCH" in
    arm)  BIN=$BASE/out/rootfs-repair/rootfs-repair-arm;  RR="qemu-arm $BIN" ;;
    host) BIN=$BASE/out/rootfs-repair/rootfs-repair-host; RR=$BIN ;;
    wasm) BIN=$BASE/out/rootfs-repair/rootfs-repair.wasm; RR="${NODE:-$(command -v node)} --experimental-strip-types --no-warnings $HERE/cli.ts $BIN" ;;
    *) echo "error: unknown arch $ARCH (expected arm|wasm|host)" >&2; exit 1 ;;
esac
[ -f "$BIN" ] || ARCH=$ARCH "$BASE/scripts/build-rootfs-repair.sh"

XZMINIDEC=
if [ -n "${XZ_EMBEDDED:-}" ]; then
    XZMINIDEC=$XZ_EMBEDDED/userspace/xzminidec
    [ -x "$XZMINIDEC" ] || make -C "$XZ_EMBEDDED/userspace" xzminidec >/dev/null
fi

if [ "$(id -u)" = 0 ]; then
    exec env RR="$RR" XZMINIDEC="$XZMINIDEC" python3 "$HERE/test.py"
fi
exec sudo env RR="$RR" XZMINIDEC="$XZMINIDEC" STOCK_BL7="${STOCK_BL7:-}" WORKDIR="${WORKDIR:-}" python3 "$HERE/test.py"
