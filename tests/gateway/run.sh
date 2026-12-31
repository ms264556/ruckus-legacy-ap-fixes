#!/bin/sh
#
# run.sh - the programs of an AP that routes (scripts/build-iptables.sh and
# build-dnsmasq.sh) under qemu: they start, and dnsmasq answers on the LAN's
# interface only, for DNS and DHCP. Two network namespaces stand for the AP and
# a host on its LAN or at its cable. Needs root, qemu-user, iproute2, python3.
#
# Usage: sudo ./tests/gateway/run.sh [mips] [ppc]   (default: both)
set -eu

BASE=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
IPT=${IPTABLES_DIR:-$BASE/out/iptables} DM=${DNSMASQ_DIR:-$BASE/out/dnsmasq}
[ "$(id -u)" = 0 ] || { echo "error: needs root" >&2; exit 1; }
[ $# -gt 0 ] || set -- mips ppc
AP=rmcgw-ap HOST=rmcgw-host
T=$(mktemp -d); PID=
clean() { [ -z "$PID" ] || kill "$PID" 2>/dev/null || true; ip netns del $AP 2>/dev/null || true; ip netns del $HOST 2>/dev/null || true; rm -rf "$T"; }
trap clean EXIT
# DHCP questions dnsmasq took. Not its answers: qemu does not turn the interface number in a big-endian program's sendmsg.
# qemu 8.2.2 (Ubuntu 24.04, the build's) does not hand over the interface of a packet it receives either, so dnsmasq drops
# every question there: DHCP is checked from 10.2 on, where it is known to work.
qemu_dhcp() { $q --version | sed -n '1s/.*version \([0-9]*\)\.\([0-9]*\).*/\1 \2/p' | { read -r a b; [ "$a" -gt 10 ] || { [ "$a" = 10 ] && [ "$b" -ge 2 ]; }; }; }
dhcp() { sleep 1; grep -c DHCPDISCOVER "$T/log" || true; }
fail() { echo "FAIL $arch: $*" >&2; cat "$T/log" >&2 2>/dev/null || true; exit 1; }

ip netns add $AP; ip netns add $HOST
for n in lan wan; do ip link add $n netns $AP type veth peer name $n netns $HOST; ip -n $AP link set $n up; ip -n $HOST link set $n up; done
ip -n $AP link set lo up
ip -n $AP addr add 192.168.77.1/24 dev lan; ip -n $AP addr add 10.94.0.21/24 dev wan
ip -n $HOST addr add 192.168.77.9/24 dev lan; ip -n $HOST addr add 10.94.0.9/24 dev wan

cat > "$T/ask.py" <<'P'
# ask.py <interface> <DNS server>: what answers DNS on that interface; asks for an address there, too.
import socket, struct, sys
dev, srv = sys.argv[1].encode(), sys.argv[2]
def sock(kind):
    s = socket.socket(socket.AF_INET, kind); s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev); s.settimeout(1.5); return s
q = b'\x12\x34\x01\x00\x00\x01' + bytes(6) + b'\x04test\x03lan\0\0\x01\0\x01'
got = []
try: s = sock(socket.SOCK_DGRAM); s.connect((srv, 53)); s.send(q); got += ['udp53'] if s.recv(999)[-4:] == bytes([192, 168, 77, 5]) else []
except OSError: pass
try: s = sock(socket.SOCK_STREAM); s.connect((srv, 53)); s.send(struct.pack('>H', len(q)) + q); got += ['tcp53'] if s.recv(999) else []
except OSError: pass
s = sock(socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1); s.bind(('', 68))
mac = bytes.fromhex('020000000009')
s.sendto(struct.pack('>BBBBIHH', 1, 1, 6, 0, 7, 0, 0x8000) + bytes(16) + mac + bytes(202) + b'\x63\x82\x53\x63\x35\x01\x01\xff' + bytes(60), ('255.255.255.255', 67))
print(' '.join(got) or 'nothing')
P

for arch; do
    q=qemu-$arch
    if qemu_dhcp; then want=1 said=", DHCP"; else want=0 said="; DHCP not checked with this qemu"; fi
    v=$($q "$IPT/iptables-$arch" iptables --version) || fail "iptables does not start"
    case "$v" in "iptables v1.8.11 (legacy)") ;; *) fail "iptables says $v" ;; esac
    ip netns exec $AP $q "$DM/dnsmasq-$arch" -k -C /dev/null --bind-interfaces --interface=lan --except-interface=lo --no-hosts --no-resolv --no-ping \
        --address=/test.lan/192.168.77.5 --dhcp-range=192.168.77.50,192.168.77.60,1h --dhcp-leasefile="$T/leases" --pid-file --log-facility="$T/log" --user=root &
    PID=$!
    sleep 2
    kill -0 $PID 2>/dev/null || fail "dnsmasq does not run"
    grep -q "DHCP, sockets bound exclusively to interface lan" "$T/log" || fail "its DHCP socket is not bound to the LAN's interface"
    lan=$(ip netns exec $HOST python3 "$T/ask.py" lan 192.168.77.1)
    [ "$lan" = "udp53 tcp53" ] || fail "on the LAN answers: $lan"
    [ "$(dhcp)" = $want ] || fail "a DHCP question on the LAN was not taken"
    ip -n $HOST addr del 192.168.77.9/24 dev lan
    ip -n $HOST route add 192.168.77.1 via 10.94.0.21
    own=$(ip netns exec $HOST python3 "$T/ask.py" wan 10.94.0.21); other=$(ip netns exec $HOST python3 "$T/ask.py" wan 192.168.77.1)
    [ "$own $other" = "nothing nothing" ] || fail "at the cable answers: $own on the AP's address, $other on the LAN's"
    [ "$(dhcp)" = $want ] || fail "a DHCP question at the cable was taken"
    ip -n $HOST route del 192.168.77.1; ip -n $HOST addr add 192.168.77.9/24 dev lan
    kill $PID; wait $PID 2>/dev/null || true; PID=; rm -f "$T/log"
    echo "ok $arch: $v; dnsmasq answers on the LAN ($lan$said), at the cable not"
done
