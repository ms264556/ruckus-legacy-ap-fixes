#!/bin/sh
#
# check-tested.sh - compare the built files with those that ran on APs.
#
# tested.sha256 lists every file of a release that runs on an AP, by the SHA-256
# of the file GitHub Actions built, with the APs it ran on. A line that starts
# with "not-run" instead of a hash names a file that ran on no AP, and why.
# "not-run:<hash>" does so for these bytes only: once the file changes, it fails.
#
# A different compiler gives different machine code from the same source, so a
# local build proves nothing about the released file: download the workflow's
# files, run those on the APs, then enter their hashes here.
#
# Usage: ./scripts/check-tested.sh [--release]    (run scripts/release.sh first)
#   --release   fail unless every file is listed and every hash agrees
set -eu

BASE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
LIST=${TESTED:-$BASE/tested.sha256}
REL=${REL:-$BASE/release}
DIST=${DIST:-$BASE/dist}
strict=0; [ "${1:-}" = --release ] && strict=1
TMP=$(mktemp); trap 'rm -f "$TMP"' EXIT
bad=0; seen=0

check() {   # name path
    seen=$((seen + 1))
    have=$(sha256sum < "$2" | cut -d' ' -f1)
    line=$(grep -E "^[^ #]+ +$1( |\$)" "$LIST" || true)
    want=${line%% *}
    if [ -z "$line" ]; then echo "NOT LISTED  $1  $have"; bad=1
    elif [ "$want" = not-run ] || [ "$want" = "not-run:$have" ]; then echo "not run     ${line#* }"
    elif [ "$want" = "$have" ]; then echo "tested      $1"
    else echo "NOT TESTED  $1  built $have, listed $want"; bad=1; fi
}

for f in "$DIST"/*/hook.sh; do [ -f "$f" ] && check hook.sh "$f"; done
for f in "$REL"/wlanpatch-*.ko "$REL"/iperf3-* "$REL"/iptables-* "$REL"/dnsmasq-* "$REL"/rmc-* "$REL"/rmc_*; do
    [ -f "$f" ] || continue
    case "$f" in
        *.tar.xz) continue ;;
        # What the AP unpacks is the file listed without .gz.
        *.gz) gzip -dc "$f" > "$TMP"; check "$(basename "$f" .gz)" "$TMP"; continue ;;
    esac
    check "$(basename "$f")" "$f"
done

[ "$seen" -gt 0 ] || { echo "error: nothing built" >&2; exit 1; }
[ "$bad" = 0 ] && { echo "check-tested: every file ran on an AP or is named as not run"; exit 0; }
echo "check-tested: run the files above on APs, then enter their hashes in tested.sha256"
[ "$strict" = 0 ]
