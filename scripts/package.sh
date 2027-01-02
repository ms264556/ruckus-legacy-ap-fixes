#!/bin/sh
#
# package.sh - assemble dist/ from the built modules and the device-side files.
#
# For each architecture built in out/<arch>/ it makes a dist/<arch>/ bundle
# (module + hook.sh + a filled manifest.env) and writes a single top-level
# dist/SHA256SUMS over every file. CI attests dist/* and attaches it to the
# release.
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
    rates=${6:-}
    rxko= rxsha=
    ko=$BASE/out/$arch/wlanpatch-$arch.ko
    [ -f "$ko" ] || return 0
    d=$DIST/$arch
    mkdir -p "$d"
    cp -f "$ko" "$d/wlanpatch-$arch.ko"
    cp -f "$BASE/deploy/hook.sh" "$d/hook.sh"
    sha=$(sha256sum "$d/wlanpatch-$arch.ko" | awk '{print $1}')
    if [ -n "$rates" ]; then
        rxko=rmc_rxrate-$arch.ko
        [ -f "$BASE/out/rxrate/$rxko" ] || { echo "error: no out/rxrate/$rxko (scripts/build-rxrate.sh $arch)" >&2; exit 1; }
        cp -f "$BASE/out/rxrate/$rxko" "$d/$rxko"
        rxsha=$(sha256sum "$d/$rxko" | awk '{print $1}')
    fi
    sed -e "s|@KO@|wlanpatch-$arch.ko|g" \
        -e "s|@SHA@|$sha|g" \
        -e "s|@KERNEL@|$kernel|g" \
        -e "s|@WLAN@|$wlan|g" \
        -e "s|@SAE@|$sae|g" \
        -e "s|@GUEST_PAGE@|$guest|g" \
        -e "s|@RXRATE_MODULE@|$rxko|g" \
        -e "s|@RXRATE_SHA@|$rxsha|g" \
        -e "s|@RXRATE@|$rates|g" \
        "$BASE/deploy/manifest.env.in" > "$d/manifest.env"
    echo "packaged $arch (sha $sha)"
}

# WPA3 on ZF7962 (9.12.3), ZF7372 (10.1.2) and R600 (Unleashed 200.7): docs/sae-passthrough.md, sections 9, 7 and 12.
emit mips  2.6.32.24 1 9.12.3.0.166:ad4392d0ab5b67605fcd7b9ceaba30b5f80be6df0f6ffa0bb942a90923b64a25,10.1.2.0.318:d8595bbcaec78798053367a7866d795d8e456df63de7e3bbae72bb1affbab8ff,200.7.10.202.145:5090cb8b0ab018dbeee7ee0a4182886bc0dcfb62e06cc4624cc51435d5b219aa 1 \
    10.1.2.0.318:c70b591d48c3b7f642d812594b566f4326ae1c76588ea4423b5a01a0db4770d9
# The receive rate on the R700 with 10.3.1.0.45: its driver for both radios is ath_pci.ko.
emit ppc   2.6.32.24 1 '' '' 10.3.1.0.45:9a996d21ea6f13649dee67129d90316251c93a7ee6fcdeea0f732e3d2761d999
emit arm   3.14.43   1
emit arm44 4.4.60    0

( cd "$DIST" && find . -type f ! -name SHA256SUMS -print0 \
    | sort -z | xargs -0 sha256sum > SHA256SUMS )

echo "--- dist/SHA256SUMS ---"
cat "$DIST/SHA256SUMS"
