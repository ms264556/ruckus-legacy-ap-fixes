#!/bin/sh
#
# build-iptables.sh - build a static iptables-<arch> for an AP that routes.
#
# ZoneDirector 10.x firmware has the kernel's NAT modules, or takes them from
# us, and no program to set rules. This one has what the firmware's own
# /etc/init.d/nat and a controller's gateway script use: the built-in targets,
# tcp, udp, icmp, icmp6, multiport, conntrack/state, mark, TCPMSS and the NAT
# targets, as iptables and ip6tables. The legacy interface only: these kernels
# have no nftables.
#
#   arm   32-bit ARMv7, kernels 3.14 and 4.4
#   mips  MIPS32r2 big-endian, kernel 2.6.32
#   ppc   32-bit PowerPC big-endian, kernel 2.6.32
#
# The compiler is Zig's bundled clang and musl, and iptables is the upstream
# release tarball; both pinned by SHA-256. iptables is GPL-2.0-or-later: the
# unchanged tarball and this script are the binary's complete source.
#
# Usage: ARCH=arm|mips|ppc ./scripts/build-iptables.sh
#   output: out/iptables/iptables-<arch>, COPYING.iptables, COPYRIGHT.musl and
#   iptables-src.tar.xz (the tarball)
#        ZIG=/path/to/zig to use an already unpacked Zig 0.14.1;
#        DOWNLOADS=<dir> to keep the downloaded tarballs (default: a temp dir).
set -eu

ARCH=${ARCH:?set ARCH=arm|mips|ppc}
BASE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${OUT:-$BASE/out/iptables}

IPT_VERSION=1.8.11
IPT_SHA256=d87303d55ef8c92bcad4dd3f978b26d272013642b029425775f5bad1009fe7b2
IPT_URL=https://www.netfilter.org/projects/iptables/files/iptables-$IPT_VERSION.tar.xz
ZIG_VERSION=0.14.1
case "$(uname -m)" in
    x86_64)  ZIG_HOST=x86_64-linux;  ZIG_SHA256=24aeeec8af16c381934a6cd7d95c807a8cb2cf7df9fa40d359aa884195c4716c ;;
    aarch64) ZIG_HOST=aarch64-linux; ZIG_SHA256=f7a654acc967864f7a050ddacfaa778c7504a0eca8d2b678839c21eea47c992b ;;
    *) echo "error: no pinned Zig for build host $(uname -m)" >&2; exit 1 ;;
esac
ZIG_URL=https://ziglang.org/download/$ZIG_VERSION/zig-$ZIG_HOST-$ZIG_VERSION.tar.xz

case "$ARCH" in
    arm)  TARGET=arm-linux-musleabi;     MCPU=generic+v7a;          HOST=arm-linux-musleabi ;;
    mips) TARGET=mips-linux-musleabi;    MCPU=mips32r2+soft_float;  HOST=mips-linux-musl ;;
    ppc)  TARGET=powerpc-linux-musleabi; MCPU=440-isel;             HOST=powerpc-linux-musl ;;
    *) echo "error: unknown ARCH=$ARCH (expected arm|mips|ppc)" >&2; exit 1 ;;
esac

export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}
export LC_ALL=C TZ=UTC

WORK=$(mktemp -d "${TMPDIR:-/tmp}/iptables-$ARCH.XXXXXX")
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
fetch "$IPT_URL" "$IPT_SHA256" "iptables-$IPT_VERSION.tar.xz"
tar -C "$WORK" -xJf "$DL/iptables-$IPT_VERSION.tar.xz"

# configure wants single-word tools.
for tool in cc ar ranlib; do
    case $tool in
        cc) cmd="cc -target $TARGET -mcpu=$MCPU" ;;
        *)  cmd=$tool ;;
    esac
    printf '#!/bin/sh\nexec "%s" %s "$@"\n' "$ZIG" "$cmd" > "$WORK/zig-$tool"
    chmod +x "$WORK/zig-$tool"
done
export ZIG_GLOBAL_CACHE_DIR=$WORK/zig-cache ZIG_LOCAL_CACHE_DIR=$WORK/zig-cache

cd "$WORK/iptables-$IPT_VERSION"
# The build takes every extension it finds; the others would treble the size.
for f in extensions/lib*.c; do
    case $f in
        extensions/libxt_standard.c|extensions/libxt_tcp.c|extensions/libxt_udp.c|extensions/libxt_multiport.c|extensions/libxt_mark.c) ;;
        extensions/libxt_conntrack.c|extensions/libxt_NAT.c|extensions/libxt_TCPMSS.c|extensions/libxt_icmp.c|extensions/libipt_icmp.c|extensions/libip6t_icmp6.c) ;;
        *) rm "$f" ;;
    esac
done
./configure --host="$HOST" --build="$(uname -m)-linux-gnu" \
    --enable-static --disable-shared --disable-nftables --disable-connlabel --disable-libipq --disable-bpf-compiler --disable-nfsynproxy \
    CC="$WORK/zig-cc" AR="$WORK/zig-ar" RANLIB="$WORK/zig-ranlib" \
    CFLAGS="-Os -ffunction-sections -fdata-sections" LDFLAGS="-static -Wl,--gc-sections -s" >"$WORK/configure.log" 2>&1 \
    || { tail -40 "$WORK/configure.log" >&2; exit 1; }
make -j"$(nproc)" >"$WORK/make.log" 2>&1 || { tail -40 "$WORK/make.log" >&2; exit 1; }

cp -f iptables/xtables-legacy-multi "$OUT/iptables-$ARCH"
cp -f COPYING "$OUT/COPYING.iptables"
cp -f "$DL/iptables-$IPT_VERSION.tar.xz" "$OUT/iptables-src.tar.xz"
cp -f "$(dirname "$ZIG")/lib/libc/musl/COPYRIGHT" "$OUT/COPYRIGHT.musl"
file "$OUT/iptables-$ARCH" 2>/dev/null || true
ls -l "$OUT/iptables-$ARCH"
