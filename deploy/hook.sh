#!/bin/sh
# AP start hook: load the wlanpatch module after the radio driver is loaded.
#
# Architecture-independent: the module filename, expected kernel and expected
# module hash all come from manifest.env next to this hook. A sentinel exists
# only while insmod runs: one left behind means the AP went down inside insmod,
# and the module is not tried again. The kernel, module hash and wlan presence
# are checked, and the firmware version: many firmwares share a kernel version,
# and /writable survives an upgrade and a factory reset, so a hook set up for
# one firmware meets the next one's driver. A manifest that names no firmware
# leaves the stock driver.
# The live wlan base/size from /proc/modules are passed as
# module parameters (WLAN=0 in the manifest: the module needs no wlan.ko). A
# trial is confirmed only after 90 s with the module and wlan still loaded.
#
# A module that takes the AP down later than insmod must not do so at every
# start. The number of tries that did not last five minutes is written to flash
# before insmod, with the module's hash and the firmware, and goes back to 0
# when the AP is still up then. After three in a row the stock driver stays,
# until the module or the firmware changes; an ordered restart gives it one more
# try, and so it does after a damaged number. Until then the number goes on over
# a change of firmware that was not ordered: a boot loader takes the other slot
# after some failed starts (a ZF7962 after five), whose firmware may be named
# too. A restart that was ordered
# (console, controller, reset button) and a power cut do not count (on PowerPC a
# power cut does: what its counters say after a crash is not known); one by an
# application does, because a hanging radio can be its reason. Ordered is what
# the firmware has added to its list of restarts since the load: the reason in
# /proc/v54bsp stays from an earlier restart when the last one gave none.
#
# The module's guest page (ZoneDirector 9.12.3) is left out after the first try
# that did not last, and after a kernel fault that the guest helper saw.
#
# A second, small module (rmc_rxrate, src/common/rxrate.c) only reads what clients send at. It goes in after
# wlanpatch, only on a release and radio driver it was proved on, and fails on its own: a load that fails is skipped, and
# one the AP did not stay up five minutes with is not loaded again until the module changes or a restart is ordered.
#
# Install: copy the bundle (module, hook.sh, manifest.env) to BASE below, then
# copy hook.sh to /writable/data/scripts/start/00-ruckus-ap-fixes.
BASE=/writable/ruckus-ap-fixes
SENTINEL=$BASE/hook.running
STATE=$BASE/state
LOG=$BASE/hook.log
MANIFEST=$BASE/manifest.env
VERSION=/etc/version
MODULES=/proc/modules
DRIVER=/lib/modules/$(uname -r)/net/wlan.ko
TRIES=$BASE/tries
MAX_TRIES=3
BSP=/proc/v54bsp
RESTARTS=/writable/etc/system/reboot_reason
UPTIME=/proc/uptime
STOPPED=$BASE/stopped
COUNTED=/tmp/ruckus-ap-fixes.counted
# There while the module leaves its guest page out; the guest helper writes it too, after a kernel fault ("fault").
GUEST_OFF=$BASE/guest-page.off
ATH=/lib/modules/$(uname -r)/net/ath_dual.ko
[ -e "$ATH" ] || ATH=${ATH%/*}/ath_pci.ko
# There from before the rate module's load until the AP has stayed up five minutes with it.
RX_MARK=$BASE/rxrate.running
RX_OFF=$BASE/rxrate.off
RX_TRIED=/tmp/ruckus-ap-fixes.rxrate

mkdir -p "$BASE"
if [ -e "$SENTINEL" ]; then
    echo "=== $(date) sentinel present: previous hook run did not finish; skipping" >> "$LOG"
    exit 0
fi

log() { echo "$*" >> "$LOG"; }
# The MIPS and PowerPC firmware has no sync; a remount writes out what is pending too.
flush() { busybox sync 2>/dev/null || mount -o remount /writable 2>/dev/null || true; }
done_ok() { flush; exit 0; }
# Was the restart the firmware noted last an ordered one?
ordered() {
    case "$restart" in
    # The texts the firmwares write for a restart by a person, the controller or a new configuration, as read in the
    # programs of 2.6 to 6.1, ZoneDirector 9.8 to 10.5 and Unleashed 200.5 to 200.18. Restarts after a failure
    # ("firmware download can't be completed", "AP lost SCG", "Failed to get ... Response") are not among them.
    # The controller's gateway watch orders its restart at the CLI and adds a line of its own.
    *"user requests reboot"* | *"user requests a reboot"* | *" rmc-gateway AP lost Gateway "* | *"ser push reset button"* | *"ser push Reset button"* | \
    *"user requests init cubic"* | *"user requests init wsgclient"* | *"user requests init cia"* | \
    *"rebooting for new software image"* | *"rebooting for new firmware image"* | *"rebooting for new configure"* | \
    *"Receives reset command from ZD"* | *"Receives Reset command from ZD"* | *"Received Reset command from ZD"* | \
    *"Receives Reset command from Unleashed Master"* | *"Received Reset command from Unleashed Master"* | \
    *"Receives Reset command from Master AP"* | *"Received Reset command from Master AP"* | \
    *"reboot by SZ"* | *"reboot by WSG"* | *"reboot due to firmware change"* | *"reboot due to WLAN migration"* | \
    *"reboot due to country code change"* | *"reboot due to certificate upgrading"* | *"reboot due to enable mesh"* | \
    *"reboot due to mesh mode change"* | *"reboot due to mesh radio changes on non-root ap"* | *"reboot due to ipmode change"* | \
    *"reboot due to management VLAN change"* | *"reboot due to max station change for AP"* | *"reboot due to switch radio band"* | \
    *"reboot due to 3radio band changed"* | *"reboot due to monitoring mode changed"* | *"reboot due to SSH Tunnel cipher changed"* | \
    *"reboot due to fips mode change"* | *"reboot due to user deleted"* | *"reboot because ssh/tls key enhance"*) return 0 ;;
    esac
    return 1
}
# Written beside the file and moved, so that a crash leaves the old or the new number.
set_tries() {
    echo "$1 $EXPECTED_SHA $firmware $restart" > "$TRIES.new" || return 1
    flush
    mv -f "$TRIES.new" "$TRIES" || return 1
    flush
}

# The rate module: never a reason to leave wlanpatch out, so every way out of here just returns.
rxrate() {
    [ -n "$RXRATE_MODULE" ] && [ -n "$RXRATE_SHA" ] || return 0
    ! lsmod 2>/dev/null | grep -q '^rmc_rxrate ' || return 0
    # Once a start: a mark found later in the same one is this load's own.
    [ ! -e "$RX_TRIED" ] || return 0
    : > "$RX_TRIED"
    after_order=
    [ "$restart" = "$seen" ] || ! ordered || after_order=1
    if [ -e "$RX_MARK" ]; then
        if [ -n "$after_order" ]; then rm -f "$RX_MARK"; else mv -f "$RX_MARK" "$RX_OFF"; fi
    elif [ -n "$after_order" ]; then
        rm -f "$RX_OFF"
    fi
    off=
    [ ! -e "$RX_OFF" ] || read -r off < "$RX_OFF"
    if [ "$off" = "$RXRATE_SHA" ]; then
        log "=== $(date) without $RXRATE_MODULE: the AP did not stay up with it"
        return 0
    fi
    # Its offsets are read from one driver: the release and that file's hash both have to be named.
    known=
    for entry in $(echo "$RXRATE" | tr , ' '); do
        [ "$running" = "${entry%%:*}" ] || continue
        echo "${entry#*:}  $ATH" | sha256sum -c - >/dev/null 2>&1 && known=1 && break
    done
    [ -n "$known" ] || return 0
    if ! echo "$RXRATE_SHA  $BASE/$RXRATE_MODULE" | sha256sum -c - >/dev/null 2>&1; then
        log "=== $(date) $RXRATE_MODULE missing or hash mismatch; not loaded"
        return 0
    fi
    echo "$RXRATE_SHA" > "$RX_MARK" || return 0
    flush
    if ! insmod "$BASE/$RXRATE_MODULE" >> "$LOG" 2>&1; then
        rm -f "$RX_MARK"
        log "=== $(date) $RXRATE_MODULE did not load; going on without it"
        return 0
    fi
    log "=== $(date) loaded $RXRATE_MODULE"
    ( sleep 300; rm -f "$RX_MARK"; flush ) &
}
restart=
seen=

MODULE=
RXRATE_MODULE=
RXRATE_SHA=
RXRATE=
EXPECTED_SHA=
EXPECTED_KERNEL=
FIRMWARE=
WLAN=1
SAE=
GUEST_PAGE=
if [ -f "$MANIFEST" ]; then
    # shellcheck disable=SC1090
    . "$MANIFEST"
fi

if [ -z "$MODULE" ] || [ -z "$EXPECTED_SHA" ] || [ -z "$EXPECTED_KERNEL" ]; then
    log "=== $(date) manifest.env incomplete; leaving stock"
    done_ok
fi
MODPATH=$BASE/$MODULE

if [ "$(uname -r)" != "$EXPECTED_KERNEL" ]; then
    log "=== $(date) kernel $(uname -r) != $EXPECTED_KERNEL; leaving stock"
    done_ok
fi

# The first word of the file: some firmware writes "10.5.1.0.282 based on ...".
running=
if [ -z "$FIRMWARE" ]; then
    log "=== $(date) manifest.env names no firmware; leaving stock"
    done_ok
fi
read -r running _ < "$VERSION"
[ -n "$running" ] || running=unknown
# An entry is one version, or a.b.c.d.* for every build of that release; anything else matches nothing.
named() (
    set -f
    IFS=,
    for entry in $FIRMWARE; do
        [ "$entry" = "$running" ] && exit 0
        release=${entry%.\*}
        [ "$release" != "$entry" ] || continue
        case "$release" in
        *[!0-9.]* | .* | *. | *..* | *.*.*.*.*) continue ;;
        *.*.*.*) ;;
        *) continue ;;
        esac
        build=${running#"$release".}
        [ "$build" != "$running" ] || continue
        case "$build" in
        "" | *[!0-9]*) ;;
        *) exit 0 ;;
        esac
    done
    exit 1
)
if ! named; then
    log "=== $(date) firmware $running is not one of $FIRMWARE; leaving stock"
    done_ok
fi

if [ ! -f "$MODPATH" ]; then
    log "=== $(date) $MODPATH missing; leaving stock"
    done_ok
fi

if ! echo "$EXPECTED_SHA  $MODPATH" | sha256sum -c - >/dev/null 2>&1; then
    log "=== $(date) $MODULE hash mismatch; leaving stock"
    done_ok
fi

params=
if [ "$WLAN" = 1 ]; then
    wlan_line=$(grep '^wlan ' "$MODULES" 2>/dev/null)
    if [ -z "$wlan_line" ]; then
        log "=== $(date) wlan not loaded at hook time; leaving stock"
        done_ok
    fi
    base=$(echo "$wlan_line" | awk '{print $6}')
    size=$(echo "$wlan_line" | awk '{print $2}')
    if [ -z "$base" ] || [ -z "$size" ]; then
        log "=== $(date) wlan base/size missing (base=$base size=$size); leaving stock"
        done_ok
    fi
    params="wlan_base=$base wlan_size=$size"
    # WPA3 only on the very driver it was proved on; any other keeps its own words.
    known=
    for entry in $(echo "$SAE" | tr , ' '); do
        [ "$running" = "${entry%%:*}" ] || continue
        known=no
        echo "${entry#*:}  $DRIVER" | sha256sum -c - >/dev/null 2>&1 && known=yes && break
    done
    case "$known" in
    yes) params="$params sae=1" ;;
    no) log "=== $(date) $DRIVER is not the driver WPA3 is known on; loading without it" ;;
    esac
fi

if lsmod 2>/dev/null | grep -q '^wlanpatch '; then
    log "=== $(date) wlanpatch already loaded; nothing to do"
    rxrate
    done_ok
fi

firmware=unknown
read -r firmware _ < "$VERSION" 2>/dev/null
[ -n "$firmware" ] || firmware=unknown
# The last restart the firmware noted, kept beside the number.
restart=$(tail -n 1 "$RESTARTS" 2>/dev/null | tr -s ' \t' ' ' | sed 's/^ //; s/ $//')
tries=0
seen=
if [ -e "$TRIES" ]; then
    sha=
    fw=
    read -r tries sha fw seen < "$TRIES"
    case "$tries" in
    [0-9]) ;;
    *) tries= ;;
    esac
    if [ -z "$tries" ] || [ "${#sha}" -ne "${#EXPECTED_SHA}" ] || [ -z "$fw" ]; then
        log "=== $(date) $TRIES unreadable; leaving stock"
        set_tries "$MAX_TRIES"
        : > "$COUNTED"
        done_ok
    fi
    [ "$sha" = "$EXPECTED_SHA" ] || tries=0
    # Stopped on the other firmware, so the stock driver ran there.
    [ "$fw" = "$firmware" ] || [ ! -e "$STOPPED" ] || tries=0
fi
boots=$(sed -n 's/.*total_boot[=:] *\([0-9]*\).*/\1/p' "$BSP/himem" 2>/dev/null | head -n 1)
if [ -e "$COUNTED" ] && [ -e "$TRIES" ]; then
    # A later run in the same start: what was noted since the first one is a restart still to come.
    restart=$seen
elif [ "$restart" != "$seen" ] && [ -n "$boots" ]; then
    # Nor is one noted in this start before the hook ran: such a line has this start's number and an uptime
    # not yet passed ("... 2026 0 day 00:01:19 8 CLI, user requests reboot ...").
    read -r up _ < "$UPTIME"
    restart=$(tail -n 20 "$RESTARTS" 2>/dev/null | tr -s ' \t' ' ' | sed 's/^ //; s/ $//' | awk -v boots="$boots" -v up="$up" '
        NF {
            for (i = 2; i < NF && $i != "day"; i++) ;
            split($(i + 1), t, ":")
            if ($(i + 2) == boots && ($(i - 1) * 24 + t[1]) * 3600 + t[2] * 60 + t[3] <= up) next
            last = $0
        }
        END { print last }')
fi
# Once per start: the last try did not last, and why the AP restarted says whether that counts.
if [ ! -e "$COUNTED" ] && [ "$tries" -gt 0 ]; then
    reason=$(cat "$BSP/reason" 2>/dev/null)
    why=
    # A power cut empties the RAM that holds both; some loaders count two for a start.
    case "$reason" in
    "" | unknown*)
        case "$(uname -m)" in
        ppc* | powerpc*) ;;
        *) [ "${boots:-9}" -gt 2 ] || why="power cut" ;;
        esac
        ;;
    esac
    if [ "$restart" != "$seen" ]; then
        reason=$restart
        ! ordered || why="ordered restart"
    fi
    if [ -n "$why" ]; then
        tries=$((tries - 1))
        [ "$why" = "power cut" ] || [ "$fw" = "$firmware" ] || tries=0
        set_tries "$tries"
        log "=== $(date) last try cut short by: $why; not counted"
    else
        log "=== $(date) last try did not last: ${reason:-reason unknown}; $tries of $MAX_TRIES"
        # The guest page goes at the first such start, the module's fixes at the third.
        [ "$GUEST_PAGE" != 1 ] || echo "$EXPECTED_SHA" > "$GUEST_OFF"
    fi
fi
# It stays out until the module changes, or an ordered restart gives it one more try. After a fault the
# next start goes without it whatever ordered that start.
if [ -e "$GUEST_OFF" ]; then
    sha=
    read -r sha < "$GUEST_OFF"
    if [ "$sha" = fault ]; then
        [ -e "$COUNTED" ] || echo "$EXPECTED_SHA" > "$GUEST_OFF"
    elif [ "$sha" != "$EXPECTED_SHA" ] || { [ ! -e "$COUNTED" ] && [ "$restart" != "$seen" ] && ordered; }; then
        rm -f "$GUEST_OFF"
    fi
    if [ -e "$GUEST_OFF" ] && [ "$GUEST_PAGE" = 1 ]; then
        params="$params guest_page=0"
        log "=== $(date) without the guest page: the AP did not stay up with it, or the kernel faulted"
    fi
fi
: > "$COUNTED"
if [ "$tries" -ge "$MAX_TRIES" ]; then
    log "=== $(date) stopped after $tries tries that did not last; leaving stock"
    set_tries "$tries" && : > "$STOPPED"
    done_ok
fi

{ echo "confirmed=0"; echo "attempts=1"; } > "$STATE"
if ! set_tries $((tries + 1)); then
    log "=== $(date) $TRIES cannot be written; leaving stock"
    done_ok
fi
rm -f "$STOPPED"

log "=== $(date) loading $MODULE $params"
touch "$SENTINEL"
flush
# shellcheck disable=SC2086
insmod "$MODPATH" $params >> "$LOG" 2>&1
rc=$?
rm -f "$SENTINEL"
if [ "$rc" -ne 0 ]; then
    log "insmod failed rc=$rc; leaving stock"
    set_tries "$tries"
    done_ok
fi

log "insmod ok; starting confirmation check"
# What the module said of this load: the AP's own logs roll over within hours.
dmesg 2>/dev/null | grep 'wlanpatch: .*matched=' | tail -n 3 >> "$LOG"
rxrate
loaded() {
    lsmod 2>/dev/null | grep -q '^wlanpatch ' && { [ "$WLAN" != 1 ] || grep -q '^wlan ' "$MODULES" 2>/dev/null; }
}
(
    sleep 90
    if loaded; then
        { echo "confirmed=1"; echo "attempts=1"; } > "$STATE"
        log "confirmed at $(date)"
    else
        log "NOT confirmed at $(date): wlanpatch or wlan missing"
    fi
    flush
    sleep 210
    if loaded; then set_tries 0; fi
) &

done_ok
