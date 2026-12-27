#!/bin/sh
# AP start hook: load the wlanpatch module after the radio driver is loaded.
#
# Architecture-independent: the module filename, expected kernel and expected
# module hash all come from manifest.env next to this hook. A sentinel exists
# only while insmod runs: one left behind means the AP went down inside insmod,
# and the module is not tried again. The kernel, module hash and wlan presence
# are checked, and the firmware version when the manifest has one: many
# firmwares share a kernel version, and /writable survives an upgrade and a
# factory reset, so a hook set up for one firmware meets the next one's driver.
# The live wlan base/size from /proc/modules are passed as
# module parameters (WLAN=0 in the manifest: the module needs no wlan.ko). A
# trial is confirmed only after 90 s with the module and wlan still loaded; an unconfirmed trial leaves the stock driver.
#
# Install: copy the bundle (module, hook.sh, manifest.env) to BASE below, then
# copy hook.sh to /writable/data/scripts/start/00-ruckus-ap-fixes.
BASE=/writable/ruckus-ap-fixes
SENTINEL=$BASE/hook.running
STATE=$BASE/state
LOG=$BASE/hook.log
MANIFEST=$BASE/manifest.env
VERSION=/etc/version

mkdir -p "$BASE"
if [ -e "$SENTINEL" ]; then
    echo "=== $(date) sentinel present: previous hook run did not finish; skipping" >> "$LOG"
    exit 0
fi

log() { echo "$*" >> "$LOG"; }
done_ok() { busybox sync 2>/dev/null || true; exit 0; }

MODULE=
EXPECTED_SHA=
EXPECTED_KERNEL=
FIRMWARE=
WLAN=1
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
[ -z "$FIRMWARE" ] || { read -r running _ < "$VERSION"; [ -n "$running" ] || running=unknown; }
case " $FIRMWARE " in
*" $running "*) ;;
*)
    log "=== $(date) firmware $running is not one of $FIRMWARE; leaving stock"
    done_ok
    ;;
esac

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
    wlan_line=$(grep '^wlan ' /proc/modules 2>/dev/null)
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
fi

if lsmod 2>/dev/null | grep -q '^wlanpatch '; then
    log "=== $(date) wlanpatch already loaded; nothing to do"
    done_ok
fi

{ echo "confirmed=0"; echo "attempts=1"; } > "$STATE"
busybox sync 2>/dev/null || true

log "=== $(date) loading $MODULE $params"
touch "$SENTINEL"
busybox sync 2>/dev/null || true
# shellcheck disable=SC2086
insmod "$MODPATH" $params >> "$LOG" 2>&1
rc=$?
rm -f "$SENTINEL"
if [ "$rc" -ne 0 ]; then
    log "insmod failed rc=$rc; leaving stock"
    done_ok
fi

log "insmod ok; starting confirmation check"
(
    sleep 90
    if lsmod 2>/dev/null | grep -q '^wlanpatch ' &&
       { [ "$WLAN" != 1 ] || grep -q '^wlan ' /proc/modules 2>/dev/null; }; then
        { echo "confirmed=1"; echo "attempts=1"; } > "$STATE"
        log "confirmed at $(date)"
    else
        log "NOT confirmed at $(date): wlanpatch or wlan missing"
    fi
    busybox sync 2>/dev/null || true
) &

done_ok
