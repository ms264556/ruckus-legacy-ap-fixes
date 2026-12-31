#!/bin/sh
#
# relay.sh - rmc-arp-relay (src/arp-relay) under qemu: an ARP frame the AP sends
# from its bridge reaches the WLAN's port twice with it (the bridge's and the
# relay's), a frame of another port does not. Needs root, qemu-user, iproute2, python3.
#
# Usage: sudo ./tests/gateway/relay.sh [mips] [ppc]   (default: both)
set -eu
BASE=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
DIR=${RELAY_DIR:-$BASE/out/arp-relay}
[ "$(id -u)" = 0 ] || { echo "error: needs root" >&2; exit 1; }
[ $# -gt 0 ] || set -- mips ppc
AP=rmcar-ap HOST=rmcar-host PID=
clean() { r=$?; [ -z "$PID" ] || kill "$PID" 2>/dev/null || true; ip netns del $AP 2>/dev/null || true; ip netns del $HOST 2>/dev/null || true; rm -f /tmp/rmcar.$$; exit $r; }
trap clean EXIT
ip netns add $AP; ip netns add $HOST
ip -n $AP link add br1 type bridge; ip -n $AP addr add 192.168.77.1/24 dev br1; ip -n $AP link set br1 up
for p in wlan0 wlan1; do ip link add $p netns $AP type veth peer name $p netns $HOST; ip -n $AP link set $p master br1; ip -n $AP link set $p up; ip -n $HOST link set $p up; done
sleep 2
cat > /tmp/rmcar.$$ <<'P'
# Asks the AP on wlan0; prints the answers seen there, and the questions wlan1 sees.
import socket, time
def sock(d):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)); s.bind((d, 0)); s.setblocking(False); return s
a, b = sock('wlan0'), sock('wlan1')
me = b'\x02\0\0\0\0\x09'
a.send(b'\xff' * 6 + me + b'\x08\x06\0\x01\x08\0\x06\x04\0\x01' + me + bytes([192, 168, 77, 9]) + bytes(6) + bytes([192, 168, 77, 1]) + bytes(18))
time.sleep(1.5)
def count(s, op, src):
    n = 0
    try:
        while True:
            f, at = s.recvfrom(200)
            n += at[2] != socket.PACKET_OUTGOING and f[21] == op and (f[6:12] == me) == src
    except BlockingIOError: return n
print(count(a, 2, False), count(b, 1, True))
P
ask() { ip netns exec $HOST python3 /tmp/rmcar.$$; }
for arch; do
    [ "$(ask)" = "1 1" ] || { echo "FAIL $arch: without the relay" >&2; exit 1; }
    ip netns exec $AP "qemu-$arch" "$DIR/rmc-arp-relay-$arch" br1 & PID=$!
    sleep 1
    got=$(ask); [ "$got" = "2 1" ] || { echo "FAIL $arch: answers and passed on questions: $got" >&2; exit 1; }
    kill $PID; wait $PID 2>/dev/null || true; PID=
    echo "ok $arch: the AP's own ARP reaches the WLAN past the bridge, a client's does not"
done
