#!/bin/sh
# run.sh - runs deploy/hook.sh against a made-up AP: which firmware it loads on.
set -u
HERE=$(CDPATH= cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fails=0
mkdir -p "$T/bin" "$T/base"
printf '#!/bin/sh\necho insmod "$@" >> "%s/loaded"\n' "$T" > "$T/bin/insmod"
printf '#!/bin/sh\nexit 0\n' > "$T/bin/lsmod"
printf '#!/bin/sh\necho 2.6.32.24\n' > "$T/bin/uname"
printf '#!/bin/sh\nexit 0\n' > "$T/bin/sleep"
chmod 755 "$T/bin/"*
echo module > "$T/base/m.ko"
sed -e "s|^BASE=.*|BASE=$T/base|" -e "s|^VERSION=.*|VERSION=$T/version|" "$HERE/../../deploy/hook.sh" > "$T/hook.sh"

# run <name> <FIRMWARE line, or -> <text of /etc/version, or -> <loads: yes|no>
run() {
    { echo "MODULE=m.ko"; echo "EXPECTED_SHA=$(sha256sum "$T/base/m.ko" | cut -d' ' -f1)"
      echo "EXPECTED_KERNEL=2.6.32.24"; echo "WLAN=0"; [ "$2" = - ] || echo "FIRMWARE='$2'"; } > "$T/base/manifest.env"
    rm -f "$T/loaded" "$T/version"
    [ "$3" = - ] || printf '%s' "$3" > "$T/version"
    PATH="$T/bin:$PATH" sh "$T/hook.sh" start 2>/dev/null
    got=no; [ -e "$T/loaded" ] && got=yes
    if [ "$got" = "$4" ]; then echo "ok   $1"; else echo "FAIL $1: loaded=$got"; fails=$((fails + 1)); fi
}

run "the same firmware"                      9.12.3.0.166 "9.12.3.0.166
" yes
run "the same firmware, more on the line"    10.5.1.0.282 "10.5.1.0.282 based on //depot/release/ap_116.0 CL 1" yes
run "another firmware"                       9.12.3.0.166 "9.8.3.0.58
" no
run "a longer version that starts the same"  10.5.1.0.28  "10.5.1.0.282 based on" no
run "the second of two versions"             "9.8.3.0.58 9.12.3.0.166" "9.12.3.0.166
" yes
run "neither of two versions"                "9.8.3.0.58 9.12.3.0.166" "10.1.2.0.318 based on" no
run "no version on the AP"                   9.12.3.0.166 - no
run "a manifest without a version"           -            "9.8.3.0.58
" yes
run "a manifest with an empty version"       ""           "9.8.3.0.58
" yes
[ "$fails" = 0 ]
