#!/bin/sh
# run.sh - runs deploy/hook.sh against a made-up AP: which firmware it loads on.
set -u
HERE=$(CDPATH= cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fails=0
mkdir -p "$T/bin" "$T/base"
printf '#!/bin/sh\necho insmod "$@" >> "%s/loaded"\n[ ! -e "%s/noted" ] || cat "%s/noted" >> "%s/restarts"\n' "$T" "$T" "$T" "$T" > "$T/bin/insmod"
echo "84.12 100.00" > "$T/uptime"
printf '#!/bin/sh\n[ ! -e "%s/loaded" ] || echo "wlanpatch 1 0"\n' "$T" > "$T/bin/lsmod"
printf '#!/bin/sh\n[ "$1" = -m ] && cat "%s/machine" || echo 2.6.32.24\n' "$T" > "$T/bin/uname"
echo mips > "$T/machine"
printf '#!/bin/sh\nkill $PPID\n' > "$T/bin/sleep"
chmod 755 "$T/bin/"*
echo module > "$T/base/m.ko"
sed -e "s|^BASE=.*|BASE=$T/base|" -e "s|^VERSION=.*|VERSION=$T/version|" -e "s|^BSP=.*|BSP=$T/bsp|" -e "s|^RESTARTS=.*|RESTARTS=$T/restarts|" -e "s|^COUNTED=.*|COUNTED=$T/counted|" -e "s|^UPTIME=.*|UPTIME=$T/uptime|" -e "s|^MODULES=.*|MODULES=$T/modules|" -e "s|^DRIVER=.*|DRIVER=$T/wlan.ko|" -e "s|^ATH=.*|ATH=$T/ath.ko|" -e "s|^RX_TRIED=.*|RX_TRIED=$T/rx.tried|" "$HERE/../../deploy/hook.sh" > "$T/hook.body"
# Functions, because busybox ash runs its own applets before anything in PATH.
{ for c in insmod lsmod uname sleep; do echo "$c() { $T/bin/$c \"\$@\"; }"; done
  # "$T/driver.sha" stands for the hash of a vendor's driver, which is not in this repository.
  cat <<EOF
sha256sum() {
    read -r want file
    if [ "\$file" = "$T/wlan.ko" ] && [ -e "$T/driver.sha" ]; then [ "\$want" = "\$(cat "$T/driver.sha")" ]; else echo "\$want  \$file" | command sha256sum "\$@"; fi
}
EOF
  cat "$T/hook.body"; } > "$T/hook.sh"
mkdir -p "$T/bsp"

# run <name> <FIRMWARE line, or -> <text of /etc/version, or -> <loads: yes|no>
run() {
    { echo "MODULE=m.ko"; echo "EXPECTED_SHA=$(sha256sum "$T/base/m.ko" | cut -d' ' -f1)"
      echo "EXPECTED_KERNEL=2.6.32.24"; echo "WLAN=0"; [ "$2" = - ] || echo "FIRMWARE=$2"; echo "${EXTRA:-}"; } > "$T/base/manifest.env"
    rm -f "$T/loaded" "$T/version" "$T/counted" "$T/base/tries"
    [ "$3" = - ] || printf '%s' "$3" > "$T/version"
    ${HOOK_SHELL:-sh} "$T/hook.sh" start 2>/dev/null
    got=no; [ -e "$T/loaded" ] && got=yes
    if [ "$got" = "$4" ]; then echo "ok   $1"; else echo "FAIL $1: loaded=$got"; fails=$((fails + 1)); fi
}

run "the same firmware"                      9.12.3.0.166 "9.12.3.0.166
" yes
run "the same firmware, more on the line"    10.5.1.0.282 "10.5.1.0.282 based on //depot/release/ap_116.0 CL 1" yes
run "another firmware"                       9.12.3.0.166 "9.8.3.0.58
" no
run "a longer version that starts the same"  10.5.1.0.28  "10.5.1.0.282 based on" no
run "the second of two versions"             "9.8.3.0.58,9.12.3.0.166" "9.12.3.0.166
" yes
run "neither of two versions"                "9.8.3.0.58,9.12.3.0.166" "10.1.2.0.318 based on" no
run "no version on the AP"                   9.12.3.0.166 - no
run "any build of the release"               "5.2.2.0.*" "5.2.2.0.2132 based on" yes
run "a build of another release"             "5.2.2.0.*" "3.6.2.0.795 based on" no
run "a release that starts the same"         "5.2.2.0.*" "5.2.2.01.2132" no
run "a release among versions"               "9.8.3.0.58,5.2.2.0.*,2.6.0.0.388" "5.2.2.0.2122" yes
run "a version beside a release"             "5.2.2.0.*,2.6.0.0.388" "2.6.0.0.388" yes
run "a version beside a release, other build" "5.2.2.0.*,2.6.0.0.388" "2.6.0.0.370" no
run "too short for a release"                "5.2.2.*" "5.2.2.0.2132" no
run "everything"                             "*" "5.2.2.0.2132" no
run "five numbers and a star"                "5.2.2.0.2132.*" "5.2.2.0.2132" no
run "a star without its dot"                 "5.2.2.0*" "5.2.2.0.2132" no
run "part of a build"                        "5.2.2.0.21*" "5.2.2.0.2132" no
run "another pattern after the release"      "'5.2.2.0.[0-9]*'" "5.2.2.0.2132" no
run "a question mark"                        "'5.2.?.0.*'" "5.2.2.0.2132" no
run "a release, no version on the AP"        "5.2.2.0.*" - no
run "a manifest without a version"           -            "9.8.3.0.58
" no
run "a manifest with an empty version"       ""           "9.8.3.0.58
" no

# WPA3: only with the release and the driver of the manifest's SAE line.
echo "wlan 2670592 8 umac, Live 0x82000000 (P)" > "$T/modules"
echo driver > "$T/driver"
KNOWN=9.12.3.0.166:$(sha256sum "$T/driver" | cut -d' ' -f1)
# sae <name> <SAE line, or -> <version> <sae=1, or nothing>
sae() {
    EXTRA="WLAN=1
$([ "$2" = - ] || echo "SAE=$2")"
    run "$1: loads" "9.12.3.0.*,10.1.1.0.*,10.1.2.0.*" "$3" yes
    params=$(cut -d' ' -f3- "$T/loaded" 2>/dev/null)
    if [ "$params" = "wlan_base=0x82000000 wlan_size=2670592${4:+ $4}" ]; then echo "ok   $1"; else echo "FAIL $1: insmod with [$params]"; fails=$((fails + 1)); fi
}
sae "no WPA3 without a driver to check"       "$KNOWN" 9.12.3.0.166
echo other > "$T/wlan.ko"
sae "no WPA3 on another driver of that build" "$KNOWN" 9.12.3.0.166
cp "$T/driver" "$T/wlan.ko"
sae "WPA3 on the driver it is known on"       "$KNOWN" 9.12.3.0.166 sae=1
sae "no WPA3 on another build"                "$KNOWN" 9.12.3.0.170
sae "no WPA3 on 10.1.2, whose words the module has too" "$KNOWN" 10.1.2.0.318
sae "no WPA3 where the manifest names none"   "" 9.12.3.0.166
sae "no WPA3 with an older manifest"          - 9.12.3.0.166
sae "no WPA3 without a hash"                  9.12.3.0.166 9.12.3.0.166
LIST="10.1.2.0.318:0000,$KNOWN,10.1.2.0.318:${KNOWN#*:}"
sae "WPA3 on the second of a list"            "$LIST" 9.12.3.0.166 sae=1
sae "WPA3 on a release's second driver"       "$LIST" 10.1.2.0.318 sae=1
sae "no WPA3 on a build not in the list"      "$LIST" 9.12.3.0.170
# The release's own SAE line against the five drivers that hold the words the module looks for.
SHIPPED=$(sed -n 's/^emit mips .* \(9[^ ]*:[0-9a-f.,:]*\) 1 \\$/\1/p' "$HERE/../../scripts/package.sh")
echo ad4392d0ab5b67605fcd7b9ceaba30b5f80be6df0f6ffa0bb942a90923b64a25 > "$T/driver.sha"
sae "shipped line: WPA3 on the ZF7962's 9.12.3 driver" "$SHIPPED" 9.12.3.0.166 sae=1
echo d8595bbcaec78798053367a7866d795d8e456df63de7e3bbae72bb1affbab8ff > "$T/driver.sha"
sae "shipped line: WPA3 on the ZF7372's 10.1.2 driver" "$SHIPPED" 10.1.2.0.318 sae=1
sae "shipped line: no WPA3 on that driver, had it another release" "$SHIPPED" 9.12.3.0.166
while read -r version sha name; do
    echo "$sha" > "$T/driver.sha"
    sae "shipped line: no WPA3 on $name" "$SHIPPED" "$version"
    sae "shipped line: no WPA3 on the driver of $name, whatever the release says" "$SHIPPED" 9.12.3.0.166
done <<'EOF'
10.1.2.0.318 4c95ef6aa7514f9817f9dfa7a537b96e8a65f28611809e812c2026109e547492 10.1.2 scorpion
10.1.2.0.318 f42c30b576832ae2aeb7c066e96c7191c474c32936cd122c0d8eb268899195ad 10.1.2 11ac-wasp
10.1.1.0.79 e35e8b07085ab6f82890be0d1f5fcb0386f36db8ee083cc86c91dec149d3c805 10.1.1 R600
EOF
rm -f "$T/driver.sha"
EXTRA=

# Restarts. The confirmation needs the module in lsmod, so "sleep" decides whether a start lasts: it ends, or it does not.
SHA=$(sha256sum "$T/base/m.ko" | cut -d' ' -f1)
{ echo "MODULE=m.ko"; echo "EXPECTED_SHA=$SHA"; echo "EXPECTED_KERNEL=2.6.32.24"; echo "WLAN=0"; echo "FIRMWARE=9.12.3.0.166,9.8.3.0.58"; } > "$T/base/manifest.env"
echo 9.12.3.0.166 > "$T/version"
fresh() { rm -f "$T/base/tries" "$T/base/stopped" "$T/base/hook.log" "$T/restarts"; }
CLI="CLI, user requests reboot via CLI command"
# start <lasts|cut> <reason of this start> <total_boot> [what the firmware noted]: sets got (did it load) and tries (the number left in flash).
start() {
    [ -z "${4:-}" ] || printf ' Sun Dec 27 16:21:34 2026     0 day 00:01:41        %3d %s\n' $(($3 - 1)) "$4" >> "$T/restarts" # the number of the start it was noted in
    printf '#!/bin/sh\n%s\n' "$([ "$1" = lasts ] && echo 'exit 0' || echo 'kill $PPID')" > "$T/bin/sleep"
    echo "$2 " > "$T/bsp/reason"
    printf ' reboot_cnt: 0\n total_boot: %s\n reboot_reason: %s\n' "$3" "$2" > "$T/bsp/himem"
    rm -f "$T/loaded" "$T/counted"
    ${HOOK_SHELL:-sh} "$T/hook.sh" start 2>/dev/null
    n=0 # the confirmation runs on after the hook has ended
    while [ "$1" = lasts ] && [ -e "$T/loaded" ] && ! grep -q "^0 " "$T/base/tries" && [ $n -lt 50 ]; do /bin/sleep 0.1; n=$((n + 1)); done
    got=no; [ -e "$T/loaded" ] && got=yes
    tries=$(cut -d' ' -f1 "$T/base/tries" 2>/dev/null)
}
is() { # is <name> <loads> <tries>
    if [ "$got" = "$2" ] && [ "$tries" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: loaded=$got tries=$tries"; fails=$((fails + 1)); fi
}
fresh
start lasts "user reboot" 5;         is "a start that lasts"                       yes 0
start cut "user reboot" 6;           is "a start that does not last"               yes 1
start cut "kernel panic" 7;          is "the second after a panic"                 yes 2
start cut "watchdog timeout" 8;      is "the third after a watchdog restart"       yes 3
start cut "kernel oops" 9;           is "the fourth start keeps the stock driver"  no  3
start lasts "user reboot" 10 "$CLI";        is "an ordered restart gives one more try"    yes 0
start cut "user reboot" 11 "$CLI"
start cut "user reboot" 12;          is "a reason left from an earlier restart counts" yes 2
start cut "user reboot" 13 "rsmd, stops APMgr and reboots AP later."; is "a restart by the firmware counts" yes 3
fresh
start cut "user reboot" 5 "$CLI"
start cut "user reboot" 6 "$CLI"
start cut "reset button" 7 "rsmd, user push Reset button"
start cut "user reboot" 8 "$CLI";           is "ordered restarts never add up"            yes 1
cat >> "$T/restarts" <<'X'
 Sun Dec 27 16:19:35 2026     0 day 02:00:13         31 CLI, user requests reboot via CLI command
 Sun Dec 27 16:19:35 2026     0 day 02:00:11         31 rmc-gateway  AP lost Gateway more than 60 seconds
X
start cut "user reboot" 32;          is "the controller's gateway watch does not"  yes 1
start cut "user reboot" 33;          is "a crash after it does"                    yes 2
start cut "user reboot" 34 "$CLI";   is "an ordered restart after that does not"   yes 2
start cut "application reboot" 35 "application, cubic, reboot due to WLAN migration"; is "nor does one for a new configuration" yes 2
start cut "application reboot" 36 "application, wsgclient, reboot due to country code change"; is "nor one for a new country code" yes 2
start cut "user reboot" 37 "rkscli -c set scg init user requests init cubic via CLI command"; is "nor the one that sets it back" yes 2
start cut "user reboot" 38 "user requests init wsgclient via CLI command"; is "nor that of 3.6.2" yes 2
fresh
start cut "unknown" 5
start cut "unknown" 1;               is "a power cut does not count"               yes 1
start cut "unknown" 2;               is "nor where the loader counts two"          yes 1
echo ppc > "$T/machine"
start cut "unknown" 1;               is "on PowerPC a power cut counts"            yes 2
echo mips > "$T/machine"
fresh
start cut "unknown" 5
start cut "unknown" 5;               is "an unknown reason counts"                 yes 2
start cut "application reboot" 3;    is "an application's restart counts"          yes 3
start cut "application reboot" 4;    is "three of them stop it"                    no  3
rm -f "$T/loaded"; ${HOOK_SHELL:-sh} "$T/hook.sh" start 2>/dev/null
[ ! -e "$T/loaded" ] && got=no || got=yes; is "the controller's run in the same start does not undo that" no 3
fresh
for boots in 5 6 7 8 9; do start lasts "application reboot" $boots; done
                                     is "a restart every half hour never adds up"  yes 0
start cut "application reboot" 10;   is "nor does one more add to those"           yes 1
sed -i "s/ 9.12.3.0.166/ 9.8.3.0.58/" "$T/base/tries"
start cut "kernel panic" 5;          is "another firmware after a failed start goes on counting" yes 2
start cut "user reboot" 6 "/usr/sbin/cubic application, cubic, reboot due to firmware change"; is "that is one restart of its own" yes 2
sed -i "s/ 9.12.3.0.166/ 9.8.3.0.58/" "$T/base/tries"
start cut "user reboot" 7 "/usr/sbin/cubic application, cubic, reboot due to firmware change"; is "an ordered upgrade starts anew" yes 1
start cut "kernel panic" 8;          is "a failed start after it counts"           yes 2
sed -i "s/ 9.12.3.0.166/ 9.8.3.0.58/" "$T/base/tries"
start cut "unknown" 1;               is "a power cut with a change of slot does not count" yes 2
fresh
# The boot loader changes slots after every failed start.
slot() { [ "$(cat "$T/version")" = 9.12.3.0.166 ] && echo 9.8.3.0.58 > "$T/version" || echo 9.12.3.0.166 > "$T/version"; }
start cut "user reboot" 5
slot; start cut "kernel panic" 6;    is "the other slot goes on counting"          yes 2
slot; start cut "kernel panic" 7;    is "and back"                                 yes 3
slot; start cut "kernel panic" 8;    is "three over both slots stop it"            no  3
start cut "kernel panic" 9;          is "it stays stopped on that firmware"        no  3
slot; start cut "user reboot" 10;    is "the stock driver ran, so another firmware starts anew" yes 1
start cut "application reboot" 11 "/usr/sbin/apmgr -r start APMgr, Receives Reset command from ZD in Run state by WLAN migration"; is "nor does a restart by ZoneDirector's controller count" yes 1
# A restart that is ordered soon after a start, before the hook runs, while it runs, or before the controller runs it once
# more: the AP is still up then, and the order says nothing about how this start came about (R510, 2026-12-28).
again() { ${HOOK_SHELL:-sh} "$T/hook.sh" start 2>/dev/null; }
# The texts as the firmwares hold them: tries stays 1 when the restart does not count and goes to 2 when it does.
texts() { # texts <tries after> <what>, one text a line
    while IFS= read -r text; do
        fresh; start cut "application reboot" 5; start cut "application reboot" 6 "$text"; is "$2: $text" yes "$1"
    done
}
texts 1 "ordered" <<'EOF'
apmgr, Receives reset command from ZD in Run state
apmgr, Receives reset command from ZD in Sole Run state
APMgr, Receives Reset command from ZD in Run state
APMgr, Received Reset command from ZD in Sole Run state
APMgr, Receives Reset command from Unleashed Master in Run state
APMgr, Received Reset command from Unleashed Master in Sole Run state
APMgr, Receives Reset command from Master AP in Run state by user
APMgr, Received Reset command from Master AP in Sole Run state
WebUI, user requests a reboot
WebUI, rebooting for new software image to take effect
WebUI, rebooting for new firmware image to take effect
WebUI, rebooting for new configure to take effect
user requests init cubic via CLI command
user requests init cia via CLI command
User push reset button
user push Reset button
application, cubic, reboot by SZ;
application, wsgclient, reboot by WSG
application, cubic, reboot due to certificate upgrading;
application, cubic, reboot due to enable mesh;
application, cubic, reboot due to mesh mode change;
APMgr: reboot due to mesh radio changes on non-root ap
application, cubic, reboot due to ipmode change;
application, cubic, reboot due to management VLAN change;
application, wsgclient, reboot due to max station change for AP
application, cubic, reboot due to switch radio band;
application, cia, reboot due to 3radio band changed;
application, cubic, reboot due to monitoring mode changed;
application, cubic, reboot due to SSH Tunnel cipher changed;
application, cia, reboot due to fips mode change;
application, cia, reboot due to user deleted;
application, cia, reboot because ssh/tls key enhance mode is enabled;
EOF
texts 2 "not ordered" <<'EOF'
apmgr, Failed to get Join Response messagae and reboot
apmgr, Failed to get Change State Response messagae and reboot.
Apmgr in IMAGE state more then 600 seconds, reboot AP
AP lost SCG more than 7200 seconds
application, cubic, reboot due to firmware download can't be completed;
application, cia, reboot due to system internal failure;
application, cia, reboot because config process is abnormal;
WebUI, Rebooting AP since firmware upgrade has taken too long!
RESET from AC is lost because its Parent AP is down. AP reboot itself.
EOF
order() { printf ' Sun Dec 27 20:36:48 2026     0 day 00:01:%s        %3d %s\n' "${2:-19}" "$1" "$CLI"; }
stop3() { fresh; start cut "user reboot" 5; start cut "user reboot" 6; start cut "user reboot" 7; start cut "user reboot" 8; }
echo 9.12.3.0.166 > "$T/version"
stop3;                               is "three plain restarts stop it"             no  3
order 8 >> "$T/restarts"; again
start cut "user reboot" 9;           is "a restart ordered before the controller's run gives one more try" yes 3
stop3; order 8 >> "$T/restarts"; again; again
start cut "user reboot" 9;           is "nor do two of its runs undo that"         yes 3
fresh; start cut "user reboot" 5
order 5 >> "$T/restarts"; again
start cut "user reboot" 6;           is "it does not count where nothing had stopped" yes 1
fresh; start cut "user reboot" 5
order 6 > "$T/noted"; start cut "user reboot" 6; : > "$T/noted"
                                     is "one ordered while the hook loads the module: this start counts" yes 2
start cut "user reboot" 7;           is "and the ordered one does not"             yes 2
fresh; start cut "user reboot" 5
order 6 >> "$T/restarts"; start cut "kernel panic" 6
                                     is "one ordered before the hook runs: this start counts" yes 2
again; start cut "user reboot" 7;    is "and the ordered one does not either"      yes 2
start cut "user reboot" 8;           is "the one after it counts again"            yes 3
fresh; start cut "user reboot" 5
order 5 >> "$T/restarts"; again
start cut "unknown" 1;               is "a power cut before the ordered restart comes does not count" yes 1
start cut "user reboot" 2;           is "and the start after it does"              yes 2
fresh; start cut "unknown" 1
order 1 >> "$T/restarts"
start cut "unknown" 1;               is "nor does one where both starts are the first" yes 1
printf '3 %s 9.12.3.0.166 %s\n' "$SHA" "$(order 7 | tr -s ' ' | sed 's/^ //')" > "$T/base/tries"; order 7 > "$T/restarts"
start cut "user reboot" 9;           is "stopped by the hook of v0.1.13, which leaves no other mark" no 3
order 9 >> "$T/restarts"; again
start cut "user reboot" 10;          is "an ordered restart gives that one more try too" yes 3
echo 9.12.3.0.166 > "$T/version"; fresh
start cut "user reboot" 5
sed -i "s/ $SHA / $(echo x | sha256sum | cut -d' ' -f1) /" "$T/base/tries"
start cut "kernel panic" 6;          is "another module starts anew"               yes 1
for bad in "" "x" "3" "-1 $SHA 9.12.3.0.166" "2 abc 9.12.3.0.166"; do
    printf '%s' "$bad" > "$T/base/tries"
    start cut "user reboot" 7
    if [ "$got" = no ] && [ "$tries" = 3 ] && grep -q "tries unreadable; leaving stock" "$T/base/hook.log"; then echo "ok   a damaged count [$bad]"
    else echo "FAIL a damaged count [$bad]: loaded=$got"; fails=$((fails + 1)); fi
done
start cut "kernel panic" 8;          is "the start after that leaves it too"       no  3
start lasts "user reboot" 9 "$CLI";         is "an ordered restart tries again"           yes 0

# The guest page: out after the first try that did not last, and after a fault its helper saw.
OFF=$T/base/guest-page.off
echo "GUEST_PAGE=1" >> "$T/base/manifest.env"
page() { # page <name> <module loads: yes|no> <with the guest page: yes|no>
    with=yes; grep -q guest_page=0 "$T/loaded" 2>/dev/null && with=no
    if [ "$got" = "$2" ] && [ "$with" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: loaded=$got page=$with"; fails=$((fails + 1)); fi
}
fresh; rm -f "$OFF"
start cut "user reboot" 5;           page "the first start has the guest page"     yes yes
start cut "kernel panic" 6;          page "the start after a crash loads the module without it" yes no
start lasts "kernel panic" 7;        page "and so does the next"                   yes no
start lasts "unknown" 1;             page "a power cut does not bring it back"     yes no
start lasts "user reboot" 8 "$CLI";  page "an ordered restart does"                yes yes
start lasts "user reboot" 9 "$CLI";  page "and it stays"                           yes yes
echo fault > "$OFF"
start lasts "user reboot" 10 "$CLI"; page "after a fault even an ordered start goes without it" yes no
start lasts "user reboot" 11 "$CLI"; page "the ordered one after that has it"      yes yes
echo fault > "$OFF"
rm -f "$T/loaded"; ${HOOK_SHELL:-sh} "$T/hook.sh" start 2>/dev/null
page "the controller's run after a fault leaves it out" yes no
[ "$(cat "$OFF")" = fault ] && echo "ok   and the next start still knows" || { echo "FAIL the fault was forgotten"; fails=$((fails + 1)); }
echo 0123 > "$OFF"
start lasts "unknown" 1;             page "another module starts with it"          yes yes
[ ! -e "$OFF" ] && echo "ok   without the old mark" || { echo "FAIL the old mark is still there"; fails=$((fails + 1)); }
sed -i '$d' "$T/base/manifest.env"; echo 1 > "$OFF"
start cut "kernel panic" 12;         page "a module without one gets no such word" yes yes

# The rate module: after wlanpatch, on the named release and driver only, and out after a start that did not last.
fresh; echo 10.1.2.0.318 > "$T/version"; echo rates > "$T/base/rx.ko"; echo ath > "$T/ath.ko"
RXSHA=$(sha256sum "$T/base/rx.ko" | cut -d' ' -f1)
{ echo "MODULE=m.ko"; echo "EXPECTED_SHA=$SHA"; echo "EXPECTED_KERNEL=2.6.32.24"; echo "WLAN=0"; echo "FIRMWARE=10.1.2.0.318,9.12.3.0.166"
  echo "RXRATE_MODULE=rx.ko"; echo "RXRATE_SHA=$RXSHA"; echo "RXRATE=10.1.2.0.318:$(sha256sum "$T/ath.ko" | cut -d' ' -f1)"; } > "$T/base/manifest.env"
# rate <name> <lasts|cut> <reason> <boot> <rate module loads: yes|no> [what the firmware noted]
rate() {
    rm -f "$T/rx.tried"
    start "$2" "$3" "$4" "${6:-}"
    n=0
    while [ "$2" = lasts ] && [ -e "$T/base/rxrate.running" ] && [ $n -lt 50 ]; do /bin/sleep 0.1; n=$((n + 1)); done
    has=no; grep -q rx.ko "$T/loaded" 2>/dev/null && has=yes
    if [ "$has" = "$5" ]; then echo "ok   $1"; else echo "FAIL $1: rate module loaded=$has"; fails=$((fails + 1)); fi
}
rm -f "$T/base/rxrate.off" "$T/base/rxrate.running"
rate "the rate module loads on its release and driver" lasts "user reboot" 5 yes
echo other > "$T/ath.ko"
rate "not on another driver of that release"  lasts "user reboot" 6 no
echo ath > "$T/ath.ko"; echo 9.12.3.0.166 > "$T/version"
rate "nor on a release it does not name"      lasts "user reboot" 7 no
echo 10.1.2.0.318 > "$T/version"; echo other > "$T/base/rx.ko"
rate "nor a file with another hash"           lasts "user reboot" 8 no
echo rates > "$T/base/rx.ko"
echo 10.3.1.0.45 > "$T/version"; cp "$T/base/manifest.env" "$T/m.env"; mv "$T/ath.ko" "$T/ath_pci.ko"
sed -i 's/^FIRMWARE=.*/FIRMWARE=10.3.1.0.45,10.3.1.0.46/; s/^RXRATE=10.1.2.0.318/RXRATE=10.3.1.0.45/' "$T/base/manifest.env"
rate "PowerPC's driver has another name"      lasts "user reboot" 8 yes
echo 10.3.1.0.46 > "$T/version"
rate "and another build of 10.3.1 is not it"  lasts "user reboot" 8 no
mv "$T/ath_pci.ko" "$T/ath.ko"; mv "$T/m.env" "$T/base/manifest.env"; echo 10.1.2.0.318 > "$T/version"
rate "a start that does not last"             cut "user reboot" 9 yes
rate "is not followed by another load"        lasts "kernel panic" 10 no
rate "nor is the one after"                   lasts "user reboot" 11 no
rate "until a restart is ordered"             lasts "user reboot" 12 yes "$CLI"
rate "a start cut short by an ordered restart" cut "user reboot" 13 yes
rate "does not keep it out"                   lasts "user reboot" 14 yes "$CLI"
rate "a failed start again"                   cut "user reboot" 15 yes
echo newer > "$T/base/rx.ko"
sed -i "s/^RXRATE_SHA=.*/RXRATE_SHA=$(sha256sum "$T/base/rx.ko" | cut -d' ' -f1)/" "$T/base/manifest.env"
rate "another rate module is loaded anew"     lasts "kernel panic" 16 yes
printf '#!/bin/sh\necho insmod "$@" >> "%s/loaded"\ncase "$1" in *rx.ko) exit 1 ;; esac\n' "$T" > "$T/bin/insmod"
rate "a rate module that does not load"       lasts "user reboot" 17 yes
is "leaves wlanpatch as it is" yes 0
[ ! -e "$T/base/rxrate.running" ] && grep -q "did not load" "$T/base/hook.log" && echo "ok   and leaves no mark" || { echo "FAIL the mark of a failed load stayed"; fails=$((fails + 1)); }
[ "$fails" = 0 ]
