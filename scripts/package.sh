#!/bin/sh
#
# package.sh - assemble dist/ from the built modules and the device-side files.
#
# For each architecture built in out/<arch>/ it makes a dist/<arch>/ bundle
# (module + hook.sh + a filled manifest.env) and writes a single top-level
# dist/SHA256SUMS over every file. CI attests dist/* and attaches it to the
# release. The firmware image repair tool (scripts/build-rootfs-repair.sh) goes
# to dist/rootfs-repair/ with liblzma's licence.
set -eu

BASE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DIST=$BASE/dist
export LC_ALL=C

rm -rf "$DIST"
mkdir -p "$DIST"

emit() {
    arch=$1
    kernel=$2
    wlan=$3
    sae=${4:-}
    guest=${5:-}
    ko=$BASE/out/$arch/wlanpatch-$arch.ko
    [ -f "$ko" ] || return 0
    d=$DIST/$arch
    mkdir -p "$d"
    cp -f "$ko" "$d/wlanpatch-$arch.ko"
    cp -f "$BASE/deploy/hook.sh" "$d/hook.sh"
    sha=$(sha256sum "$d/wlanpatch-$arch.ko" | awk '{print $1}')
    sed -e "s|@KO@|wlanpatch-$arch.ko|g" \
        -e "s|@SHA@|$sha|g" \
        -e "s|@KERNEL@|$kernel|g" \
        -e "s|@WLAN@|$wlan|g" \
        -e "s|@SAE@|$sae|g" \
        -e "s|@GUEST_PAGE@|$guest|g" \
        "$BASE/deploy/manifest.env.in" > "$d/manifest.env"
    echo "packaged $arch (sha $sha)"
}

# WPA3 on the ZF7962 with ZoneDirector 9.12.3 and the ZF7372 with 10.1.2: docs/sae-passthrough.md, sections 9 and 7.
emit mips  2.6.32.24 1 9.12.3.0.166:ad4392d0ab5b67605fcd7b9ceaba30b5f80be6df0f6ffa0bb942a90923b64a25,10.1.2.0.318:d8595bbcaec78798053367a7866d795d8e456df63de7e3bbae72bb1affbab8ff 1
emit ppc   2.6.32.24 1
emit arm   3.14.43   1
emit arm44 4.4.60    0

for f in rootfs-repair-arm rootfs-repair.wasm COPYING.xz LICENSE.wasi-libc; do
    [ -f "$BASE/out/rootfs-repair/$f" ] || continue
    mkdir -p "$DIST/rootfs-repair"
    cp -f "$BASE/out/rootfs-repair/$f" "$DIST/rootfs-repair/$f"
    echo "packaged $f"
done
if [ -f "$DIST/rootfs-repair/rootfs-repair.wasm" ]; then
    cp -f "$BASE/src/rootfs-repair/rootfs-repair.ts" "$DIST/rootfs-repair/rootfs-repair.ts"
    echo "packaged rootfs-repair.ts"
fi

( cd "$DIST" && find . -type f ! -name SHA256SUMS -print0 \
    | sort -z | xargs -0 sha256sum > SHA256SUMS )

echo "--- dist/SHA256SUMS ---"
cat "$DIST/SHA256SUMS"
