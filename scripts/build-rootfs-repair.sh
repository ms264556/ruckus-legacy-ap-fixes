#!/bin/sh
#
# build-rootfs-repair.sh - build the static rootfs-repair for the ARM APs.
#
# rootfs-repair (src/rootfs-repair) corrects one file inside a firmware image on
# the AP itself, where there is no xz or squashfs tool: one static file, linked
# against liblzma (the xz encoder and decoder) and musl.
#
#   arm   32-bit ARMv7, kernel 4.4.60 (R730, R750, R850 family)
#   wasm  WebAssembly (WASI), run by src/rootfs-repair/rootfs-repair.ts in Node or a browser
#   host  the build machine, for tests
#
# The compiler is Zig's bundled clang and musl, pinned by version and SHA-256
# (ARCH=host uses cc), and liblzma is the upstream xz release tarball, pinned by
# SHA-256.
#
# Usage: ARCH=arm|wasm|host ./scripts/build-rootfs-repair.sh
#   output: out/rootfs-repair/rootfs-repair-<arch> (rootfs-repair.wasm for wasm), plus the licences the binary
#   carries: out/rootfs-repair/COPYING.xz (0BSD) and, for arm, COPYRIGHT.musl (MIT)
#        ZIG=/path/to/zig to use an already unpacked Zig 0.14.1;
#        DOWNLOADS=<dir> to keep the downloaded tarballs (default: a temp dir).
set -eu

ARCH=${ARCH:?set ARCH=arm|wasm|host}
BASE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
OUT=${OUT:-$BASE/out/rootfs-repair}

XZ_VERSION=5.6.4
XZ_SHA256=269e3f2e512cbd3314849982014dc199a7b2148cf5c91cedc6db629acdf5e09b
XZ_URL=https://github.com/tukaani-project/xz/releases/download/v$XZ_VERSION/xz-$XZ_VERSION.tar.gz
ZIG_VERSION=0.14.1
case "$(uname -m)" in
    x86_64)  ZIG_HOST=x86_64-linux;  ZIG_SHA256=24aeeec8af16c381934a6cd7d95c807a8cb2cf7df9fa40d359aa884195c4716c ;;
    aarch64) ZIG_HOST=aarch64-linux; ZIG_SHA256=f7a654acc967864f7a050ddacfaa778c7504a0eca8d2b678839c21eea47c992b ;;
    *) echo "error: no pinned Zig for build host $(uname -m)" >&2; exit 1 ;;
esac
ZIG_URL=https://ziglang.org/download/$ZIG_VERSION/zig-$ZIG_HOST-$ZIG_VERSION.tar.xz

case "$ARCH" in
    arm)  TARGET=arm-linux-musleabi; MCPU=generic+v7a; HOST=arm-linux-musleabi ;;
    wasm) TARGET=wasm32-wasi; MCPU=mvp+bulk_memory+mutable_globals+sign_ext+nontrapping_fptoint; HOST=wasm32-wasi ;;
    host) ;;
    *) echo "error: unknown ARCH=$ARCH (expected arm|wasm|host)" >&2; exit 1 ;;
esac

export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}
export LC_ALL=C TZ=UTC

WORK=$(mktemp -d "${TMPDIR:-/tmp}/rootfs-repair-$ARCH.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
DL=${DOWNLOADS:-$WORK/dl}
mkdir -p "$DL" "$OUT"

# fetch <url> <sha256> <file>: download once, always verify.
fetch() {
    [ -f "$DL/$3" ] || curl -sSfL -o "$DL/$3" "$1"
    echo "$2  $DL/$3" | sha256sum -c - >/dev/null || { echo "error: $3 does not match its pinned SHA-256" >&2; rm -f "$DL/$3"; exit 1; }
}

if [ "$ARCH" = host ]; then
    CC=${CC:-cc}; AR=ar; RANLIB=ranlib; HOSTFLAG=
else
    if [ -z "${ZIG:-}" ]; then
        fetch "$ZIG_URL" "$ZIG_SHA256" "zig-$ZIG_HOST-$ZIG_VERSION.tar.xz"
        tar -C "$WORK" -xJf "$DL/zig-$ZIG_HOST-$ZIG_VERSION.tar.xz"
        ZIG=$WORK/zig-$ZIG_HOST-$ZIG_VERSION/zig
    fi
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
    CC=$WORK/zig-cc; AR=$WORK/zig-ar; RANLIB=$WORK/zig-ranlib; HOSTFLAG="--host=$HOST"
fi

fetch "$XZ_URL" "$XZ_SHA256" "xz-$XZ_VERSION.tar.gz"
tar -C "$WORK" -xzf "$DL/xz-$XZ_VERSION.tar.gz"

# liblzma only: no programs, no threads, CRC32 as the only integrity check.
cd "$WORK/xz-$XZ_VERSION"
./configure $HOSTFLAG --build="$(uname -m)-linux-gnu" --prefix="$WORK/prefix" \
    --disable-shared --enable-static --disable-xz --disable-xzdec --disable-lzmadec --disable-lzmainfo \
    --disable-lzma-links --disable-scripts --disable-doc --disable-nls --enable-threads=no \
    --enable-checks=crc32 --disable-microlzma --disable-lzip-decoder \
    CC="$CC" AR="$AR" RANLIB="$RANLIB" CFLAGS="-O2 -ffunction-sections -fdata-sections" >"$WORK/configure.log" 2>&1 \
    || { tail -40 "$WORK/configure.log" >&2; exit 1; }
make -j"$(nproc)" install >"$WORK/make.log" 2>&1 || { tail -40 "$WORK/make.log" >&2; exit 1; }

case "$ARCH" in
    wasm) BIN=$OUT/rootfs-repair.wasm; LINK="-Wl,--gc-sections -s" ;;
    *)    BIN=$OUT/rootfs-repair-$ARCH; LINK="-static -Wl,--gc-sections -s" ;;
esac
"$CC" -O2 -std=c99 -Wall -Wextra -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -ffunction-sections -fdata-sections \
    -I"$WORK/prefix/include" -o "$BIN" "$BASE/src/rootfs-repair/rootfs-repair.c" \
    "$WORK/prefix/lib/liblzma.a" $LINK

cp -f COPYING.0BSD "$OUT/COPYING.xz"
[ "$ARCH" != arm ] || cp -f "$(dirname "$ZIG")/lib/libc/musl/COPYRIGHT" "$OUT/COPYRIGHT.musl"
[ "$ARCH" != wasm ] || cp -f "$(dirname "$ZIG")/lib/libc/wasi/LICENSE" "$OUT/LICENSE.wasi-libc"
file "$BIN" 2>/dev/null || true
ls -l "$BIN"
