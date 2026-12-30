#!/bin/sh
# Tests scripts/check-tested.sh on made-up files.
set -eu
BASE=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/release" "$T/dist/mips"
echo a > "$T/release/wlanpatch-mips.ko"; echo b > "$T/release/rmc-x-arm"; echo c > "$T/dist/mips/hook.sh"; echo d > "$T/release/rmc-x-src.tar.xz"
h() { sha256sum < "$1" | cut -d' ' -f1; }
run() { TESTED=$T/list REL=$T/release DIST=$T/dist "$BASE/scripts/check-tested.sh" "$@" > "$T/out" 2>&1; }
ok() { echo "ok   $1"; }
no() { echo "FAIL $1"; cat "$T/out"; exit 1; }
all() { { echo "# a comment"; echo "$(h "$T/release/wlanpatch-mips.ko")  wlanpatch-mips.ko  an AP"; echo "$(h "$T/dist/mips/hook.sh")  hook.sh  an AP"; echo "not-run  rmc-x-arm  no such AP"; } > "$T/list"; }

all; run --release && ok "all listed" || no "all listed"
grep -q "not run .*rmc-x-arm" "$T/out" && ok "a file that ran nowhere is shown" || no "a file that ran nowhere is shown"
echo other > "$T/release/wlanpatch-mips.ko"
run --release && no "another hash stops a release" || ok "another hash stops a release"
run && ok "another hash is only shown without --release" || no "another hash is only shown without --release"
echo a > "$T/release/wlanpatch-mips.ko"; echo e | gzip > "$T/release/rmc-x-arm.gz"; sed -i "s/^not-run /$(h "$T/release/rmc-x-arm") /" "$T/list"
run --release && no "a .gz with another file in it stops a release" || ok "a .gz with another file in it stops a release"
gzip -c "$T/release/rmc-x-arm" > "$T/release/rmc-x-arm.gz"
run --release && ok "a .gz of the tested file is fine" || no "a .gz of the tested file is fine"
all; sed -i '/hook.sh/d' "$T/list"
run --release && no "a missing line stops a release" || ok "a missing line stops a release"
all; sed -i "s/^not-run /not-run:$(h "$T/release/rmc-x-arm") /" "$T/list"
run --release && grep -q "not run .*rmc-x-arm" "$T/out" && ok "a file not run is fine for its own hash" || no "a file not run is fine for its own hash"
all; sed -i "s/^not-run /not-run:$(h "$T/dist/mips/hook.sh") /" "$T/list"
run --release && no "a changed file not run stops a release" || ok "a changed file not run stops a release"
rm -rf "$T/release" "$T/dist"
run && no "nothing built is an error" || ok "nothing built is an error"
