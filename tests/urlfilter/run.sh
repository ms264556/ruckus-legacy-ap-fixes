#!/bin/sh
#
# run.sh - tests that rmc-urlfilter answers a lookup with the length each firmware's librsm takes
# (rsm_urlfilter_get_category drops any other), on a Linux build host.
#
# Usage: tests/urlfilter/run.sh
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC=$HERE/../../src/urlfilter
WORK=$(mktemp -d)
agent=
trap '[ -z "$agent" ] || kill "$agent" 2>/dev/null; rm -rf "$WORK"' EXIT

${CC:-cc} -std=c11 -D_DEFAULT_SOURCE -DVERSION_FILE="\"$WORK/version\"" -Os -Wall -Wextra -Werror -o "$WORK/urlfilter" \
    "$SRC/rmc-urlfilter.c" "$SRC/rmc-filter.c" -lpthread

echo "listed.example" > "$WORK/list"
echo "0 $WORK/list" > "$WORK/sources"
"$WORK/urlfilter" -B "$WORK/sources" -o "$WORK/filter.bin" -w "$WORK" > /dev/null

failed=0
# try <text of /etc/version> <-x for a request of 6.x and 7.x, or ""> <length of the reply> <context: echoed|absent>
try() {
    echo "$1" > "$WORK/version"
    # Nothing listens at the address: the answer is from the filter file.
    "$WORK/urlfilter" -f -s "$WORK/sock" -p "$WORK/pid" -a 127.0.0.1:9 -d "$WORK" 2>/dev/null &
    agent=$!
    n=0
    while [ ! -S "$WORK/sock" ] && [ $n -lt 50 ]; do sleep 0.1; n=$((n + 1)); done
    answer=$("$WORK/urlfilter" -q listed.example $2 -s "$WORK/sock" 2>&1 || true)
    kill "$agent"; wait "$agent" 2>/dev/null || true
    agent=
    rm -f "$WORK/sock"
    case "$answer" in
    "$3 bytes: type 1 "*" confidence 99 context $4") echo "ok   $1: $3 bytes" ;;
    *) echo "FAIL $1: wanted $3 bytes, context $4: $answer"; failed=1 ;;
    esac
}

try "3.6.2.0.795"                      "" 148 echoed
try "5.1.1.0.2150"                     "" 212 absent
try "7.2.0.0.5111"                     -x 224 absent
try "10.1.2.0.318 based on //depot/x"  "" 148 absent
try "10.3.1.0.45"                      "" 212 absent
try "10.5.1.0.282"                     "" 212 absent
try "200.15.6.212.27"                  "" 212 absent
exit $failed
