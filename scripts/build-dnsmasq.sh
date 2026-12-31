#!/bin/sh
#
# build-dnsmasq.sh - build a static dnsmasq-<arch> for an AP that routes and
# whose firmware has none (ZoneDirector 10.1.2 and 10.3.1 on 802.11n and R700 APs).
#
# DHCP and DNS for IPv4 only. The compiler is Zig's bundled clang and musl, and
# dnsmasq is the upstream release tarball; both pinned by SHA-256. One change:
# src/dnsmasq/bind-to-interface.patch. dnsmasq is GPL-2.0-only OR GPL-3.0-only:
# dnsmasq-src.tar.xz, the changed source with the patch and this script, is the
# binary's complete source.
#
# Usage: ARCH=arm|mips|ppc ./scripts/build-dnsmasq.sh
#   output: out/dnsmasq/dnsmasq-<arch>, COPYING.dnsmasq, COPYRIGHT.musl and
#   dnsmasq-src.tar.xz (the changed source)
#        ZIG=/path/to/zig to use an already unpacked Zig 0.14.1;
#        DOWNLOADS=<dir> to keep the downloaded tarballs (default: a temp dir).
set -eu

ARCH=${ARCH:?set ARCH=arm|mips|ppc}
BASE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${OUT:-$BASE/out/dnsmasq}

DM_VERSION=2.93
DM_SHA256=0c00d4e5c97c8306e5fb932b348b34269c9c29a0e7df0e8e82958b407092bc19
DM_URL=https://thekelleys.org.uk/dnsmasq/dnsmasq-$DM_VERSION.tar.xz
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

export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}
export LC_ALL=C TZ=UTC

WORK=$(mktemp -d "${TMPDIR:-/tmp}/dnsmasq-$ARCH.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
DL=${DOWNLOADS:-$WORK/dl}
mkdir -p "$DL" "$OUT"

# fetch <url> <sha256> <file>: download once, always verify.
fetch() {
    [ -f "$DL/$3" ] || curl -sSfL --retry 5 --retry-all-errors -o "$DL/$3" "$1"
    echo "$2  $DL/$3" | sha256sum -c - >/dev/null || { echo "error: $3 does not match its pinned SHA-256" >&2; rm -f "$DL/$3"; exit 1; }
}

if [ -z "${ZIG:-}" ]; then
    fetch "$ZIG_URL" "$ZIG_SHA256" "zig-$ZIG_HOST-$ZIG_VERSION.tar.xz"
    tar -C "$WORK" -xJf "$DL/zig-$ZIG_HOST-$ZIG_VERSION.tar.xz"
    ZIG=$WORK/zig-$ZIG_HOST-$ZIG_VERSION/zig
fi
fetch "$DM_URL" "$DM_SHA256" "dnsmasq-$DM_VERSION.tar.xz"
tar -C "$WORK" -xJf "$DL/dnsmasq-$DM_VERSION.tar.xz"
export ZIG_GLOBAL_CACHE_DIR=$WORK/zig-cache ZIG_LOCAL_CACHE_DIR=$WORK/zig-cache

SRC=$WORK/dnsmasq-$DM_VERSION
patch -d "$SRC" -p1 --no-backup-if-mismatch < "$BASE/src/dnsmasq/bind-to-interface.patch"
cp -f "$BASE/src/dnsmasq/bind-to-interface.patch" "$BASE/scripts/build-dnsmasq.sh" "$SRC/"
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX \
    -C "$WORK" -cf - "dnsmasq-$DM_VERSION" | xz -9 -T1 > "$OUT/dnsmasq-src.tar.xz"

make -C "$SRC" -j"$(nproc)" \
    CC="$ZIG cc -target $TARGET -mcpu=$MCPU" \
    COPTS="-DNO_DHCP6 -DNO_TFTP -DNO_AUTH -DNO_IPSET -DNO_SCRIPT -DNO_LOOP -DNO_DUMPFILE -DNO_INOTIFY -DNO_ID" \
    CFLAGS="-Os -ffunction-sections -fdata-sections" LDFLAGS="-static -Wl,--gc-sections -s" >"$WORK/make.log" 2>&1 \
    || { tail -40 "$WORK/make.log" >&2; exit 1; }

cp -f "$SRC/src/dnsmasq" "$OUT/dnsmasq-$ARCH"
cp -f "$SRC/COPYING" "$OUT/COPYING.dnsmasq"
cp -f "$(dirname "$ZIG")/lib/libc/musl/COPYRIGHT" "$OUT/COPYRIGHT.musl"
file "$OUT/dnsmasq-$ARCH" 2>/dev/null || true
ls -l "$OUT/dnsmasq-$ARCH"
