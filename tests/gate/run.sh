#!/bin/sh
#
# run.sh - tests of src/gate: the module against a stand-in for the kernel (32-bit big-endian code: needs qemu-mips and
# mips-linux-gnu-gcc with its libc, or ZIG=/path/to/zig), and the program's DHCP on this host, between two network
# namespaces (needs root, iproute2, python3).
#
# Usage: sudo tests/gate/run.sh
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
WORK=$(mktemp -d) PID= AP=rmcgate-ap HOST=rmcgate-host
clean() { [ -z "$PID" ] || kill "$PID" 2>/dev/null || true; ip netns del $AP 2>/dev/null || true; ip netns del $HOST 2>/dev/null || true; rm -rf "$WORK"; }
trap clean EXIT

if [ -n "${ZIG:-}" ]; then
    mips="$ZIG cc -target mips-linux-musleabi -mcpu=mips32r2+soft_float -fno-sanitize=all"
else
    mips="mips-linux-gnu-gcc -mabi=32 -march=mips32r2"
fi
if command -v qemu-mips > /dev/null && command -v "${mips%% *}" > /dev/null; then
    $mips -fno-builtin -fno-strict-aliasing -static -O1 -Wall -Wextra -o "$WORK/mod" "$HERE/test_gate.c"
    echo "module:"; qemu-mips "$WORK/mod"
elif [ -n "${CI:-}" ]; then
    echo "error: no MIPS compiler or qemu-mips to test the module with" >&2; exit 1
else
    echo "module: not tested, no MIPS compiler or qemu-mips"
fi

[ "$(id -u)" = 0 ] || { echo "program: not tested, needs root"; [ -z "${CI:-}" ]; exit; }
echo "program:"
: > "$WORK/proc"; echo "nameserver 9.9.9.9" > "$WORK/resolv"
${CC:-cc} -std=c11 -D_GNU_SOURCE -g -O1 -fsanitize=address,undefined -Wall -Wextra -Werror -DPROC="\"$WORK/proc\"" -DROUTES='"/proc/net/route"' \
    -DRESOLV="\"$WORK/resolv\"" -o "$WORK/gate" "$HERE/../../src/gate/rmc-gate.c"
ip netns add $AP; ip netns add $HOST
ip -n $AP link add br0 type dummy; ip -n $AP addr add 10.94.0.21/24 dev br0; ip -n $AP link set br0 up; ip -n $AP route add default via 10.94.0.1
ip -n $AP link add br1 type bridge; ip -n $AP addr add 192.168.77.1/24 dev br1; ip -n $AP link set br1 up
ip -n $AP link add wlan0 type veth peer name c0 netns $HOST; ip -n $AP link set wlan0 master br1 up; ip -n $HOST link set c0 up; sleep 2
go() { ip netns exec $AP "$WORK/gate" 192.168.77.1/24 192.168.77.50 192.168.77.70 3600 192.168.77.1 "$WORK/leases" "$WORK/state" & PID=$!; sleep 1; }
state() { [ "$(cat "$WORK/state")" = "$1" ] || { echo "FAIL state $(cat "$WORK/state"), not $1"; exit 1; }; echo "ok   state $1"; }
ask() { ip netns exec $HOST python3 "$HERE/tdhcp.py" "$@" > "$WORK/o" || { cat "$WORK/o"; exit 1; }; cat "$WORK/o"; if grep -q '^FAIL' "$WORK/o"; then exit 1; fi; }
go; ask; state up; a=$(tail -n 1 "$WORK/o")
# A restart without the leases: a client keeps its address.
kill $PID; wait $PID 2>/dev/null || true; rm "$WORK/leases"; go; ask "$a"
ip -n $AP addr flush dev br0; ip -n $AP addr add 192.168.77.9/24 dev br0; sleep 3; state overlap
