#!/bin/sh
#
# run.sh - tests for rmc-radiusd's guest-pass roles (guestd, portal) on a Linux build host.
#
# Usage: tests/guest/run.sh                     build the roles for the host (cc) and test them
#        tests/guest/run.sh qemu-arm out/radiusd/rmc-radiusd-arm
#                                               test a built rmc-radiusd (any command that runs it)
# The station table of ZoneDirector firmware exists on an AP only: the host build reads a stand-in (station.c), and the
# tests of --stations run with that build alone.
# Needs python3 and a C compiler; the stand-in idm, authd, controller port and hostapd are Python (test_guest.py).
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC=$HERE/../../src/radiusd/guest

if [ $# -eq 0 ]; then
    BUILD=$(mktemp -d)
    trap 'rm -rf "$BUILD"' EXIT
    ${CC:-cc} -std=gnu99 -Os -Wall -Wextra -Werror -I"$SRC" -o "$BUILD/rmc-guest-host" \
        "$HERE/main.c" "$HERE/sha256.c" "$SRC/rmc-guest.c" "$SRC/rmc-guestd.c" "$SRC/rmc-portal.c" \
        "$SRC/rmc-relay.c" "$SRC/rmc-nat.c" "$HERE/station.c"
    ${CC:-cc} -std=gnu99 -g -O1 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all -I"$SRC" \
        -o "$BUILD/nat" "$HERE/nat.c" "$SRC/rmc-nat.c"
    "$BUILD/nat"
    if unshare -Urnm true 2>/dev/null; then
        unshare -Urnm python3 "$HERE/relay.py" "$BUILD/rmc-guest-host"
    else
        echo "relay: skipped, this host allows no user namespaces"
    fi
    ${CC:-cc} -std=gnu99 -Os -Wall -Wextra -Werror -I"$SRC" -o "$BUILD/lists" "$HERE/lists.c" "$SRC/rmc-station.c"
    "$BUILD/lists"
    RMC_TEST_STATIONS=1; export RMC_TEST_STATIONS
    set -- "$BUILD/rmc-guest-host"
fi
python3 "$HERE/test_guest.py" "$@"
