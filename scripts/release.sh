#!/bin/sh
#
# release.sh - assemble release assets from the packaged dist/ tree.
#
# Produces release/ with, for each architecture built:
#   wlanpatch-<arch>.ko                            the loadable module (loose)
#   ruckus-legacy-ap-fixes-<arch>-<ver>.tar.gz     module + hook.sh + manifest.env
#   iperf3-<arch>, LICENSE.iperf3, COPYRIGHT.musl    static iperf3 (scripts/build-iperf3.sh), when built
#   rmc-urlfilter-<arch>                           the uf_agent stand-in (scripts/build-urlfilter.sh), when built
#   rmc_rxrate-<arch>.ko                           the receive-rate module, also in the tarball (scripts/build-rxrate.sh), where it is packaged
#   rmc_dpi-mips.ko, rmc-traffic-mips              the traffic engine of ZoneDirector 9.12.3 (scripts/build-dpi.sh), when built
#   rmc-dpi-shim-<arch>.so                         avpd's DPI memory-gate shim (scripts/build-urlfilter.sh), when built
#   iptables-<arch>, dnsmasq-<arch>, their -src.tar.xz and COPYING files
#                                                  what an AP needs to route (scripts/build-iptables.sh, build-dnsmasq.sh), when built
#   rmc-radiusd-<arch>[.gz], rmc-radiusd-src.tar.xz, COPYING.hostapd, COPYING.wolfssl
#                                                  hostapd's RADIUS server and its source (scripts/build-radiusd.sh), when built
#   rmc-arp-relay-<arch>                           ARP past the client isolation of an AP that routes (scripts/build-arp-relay.sh), when built
#   rmc-ftbridge-<arch>                            802.11r fast-roaming bridge for SmartZone <-> ZD/Unleashed (scripts/build-ftbridge.sh), when built
# plus a single release/SHA256SUMS over all of them. CI uploads release/,
# attests every file in it, and attaches them to the GitHub release.
#
# Usage: ./scripts/release.sh <version>    (run scripts/package.sh first)
set -eu

VER=${1:?usage: release.sh <version>}
BASE=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DIST=$BASE/dist
REL=$BASE/release
export LC_ALL=C
EPOCH=${SOURCE_DATE_EPOCH:-0}

[ -d "$DIST" ] || { echo "error: no dist/; run scripts/package.sh first" >&2; exit 1; }

# Nothing is released from a history that holds a vendor's code.
(cd "$BASE" && python3 scripts/check-vendor-code.py)

rm -rf "$REL"
mkdir -p "$REL"

emit() {
    arch=$1
    ko=$DIST/$arch/wlanpatch-$arch.ko
    [ -f "$ko" ] || return 0
    cp -f "$ko" "$REL/wlanpatch-$arch.ko"
    # The receive-rate module, where the bundle has it.
    [ ! -f "$DIST/$arch/rmc_rxrate-$arch.ko" ] || cp -f "$DIST/$arch/rmc_rxrate-$arch.ko" "$REL/rmc_rxrate-$arch.ko"
    # Deterministic tarball of the install bundle.
    tar --sort=name --mtime="@$EPOCH" --owner=0 --group=0 --numeric-owner \
        -C "$DIST/$arch" -czf "$REL/ruckus-legacy-ap-fixes-$arch-$VER.tar.gz" .
    echo "release asset: wlanpatch-$arch.ko + ruckus-legacy-ap-fixes-$arch-$VER.tar.gz"
}

emit mips
emit ppc
emit arm
emit arm44

# The static iperf3 builds (scripts/build-iperf3.sh), loose, with the licences they carry.
for f in iperf3-mips iperf3-ppc iperf3-arm LICENSE.iperf3 COPYRIGHT.musl; do
    [ -f "$BASE/out/iperf3/$f" ] || continue
    cp -f "$BASE/out/iperf3/$f" "$REL/$f"
    echo "release asset: $f"
done

# The uf_agent stand-in and the DPI shim (scripts/build-urlfilter.sh), loose; the agent links musl, whose licence ships
# with iperf3, and the shim links nothing.
for f in rmc-urlfilter-mips rmc-urlfilter-ppc rmc-urlfilter-arm rmc-dpi-shim-mips.so rmc-dpi-shim-ppc.so rmc-dpi-shim-arm.so; do
    [ -f "$BASE/out/urlfilter/$f" ] || continue
    cp -f "$BASE/out/urlfilter/$f" "$REL/$f"
    echo "release asset: $f"
done

# The traffic engine for ZoneDirector 9.12.3 (scripts/build-dpi.sh), loose: the kernel module and its program, which links musl.
for f in rmc_dpi-mips.ko rmc-traffic-mips; do
    [ -f "$BASE/out/dpi/$f" ] || continue
    cp -f "$BASE/out/dpi/$f" "$REL/$f"
    echo "release asset: $f"
done

# iptables and dnsmasq for an AP that routes, loose, with their source (GPL) and licences; both link musl.
for f in iptables/iptables-mips iptables/iptables-ppc iptables/iptables-src.tar.xz iptables/COPYING.iptables \
         dnsmasq/dnsmasq-mips dnsmasq/dnsmasq-ppc dnsmasq/dnsmasq-src.tar.xz dnsmasq/COPYING.dnsmasq; do
    [ -f "$BASE/out/$f" ] || continue
    cp -f "$BASE/out/$f" "$REL/${f#*/}"
    echo "release asset: ${f#*/}"
done

# The ARP relay for an AP that routes (scripts/build-arp-relay.sh), loose; it links musl.
for f in rmc-arp-relay-mips rmc-arp-relay-ppc; do
    [ -f "$BASE/out/arp-relay/$f" ] || continue
    cp -f "$BASE/out/arp-relay/$f" "$REL/$f"
    echo "release asset: $f"
done

# The 802.11r bridge for SmartZone <-> ZD/Unleashed interop (scripts/build-ftbridge.sh), loose; it links musl.
for f in rmc-ftbridge-mips rmc-ftbridge-ppc rmc-ftbridge-arm; do
    [ -f "$BASE/out/ftbridge/$f" ] || continue
    cp -f "$BASE/out/ftbridge/$f" "$REL/$f"
    echo "release asset: $f"
done

# hostapd's RADIUS server (scripts/build-radiusd.sh), loose, with its corresponding source (wolfSSL is GPL) and the
# licences it carries beside musl's.
for f in rmc-radiusd-mips rmc-radiusd-ppc rmc-radiusd-arm rmc-radiusd-mips.gz rmc-radiusd-ppc.gz rmc-radiusd-arm.gz \
         rmc-radiusd-src.tar.xz COPYING.hostapd COPYING.wolfssl; do
    [ -f "$BASE/out/radiusd/$f" ] || continue
    cp -f "$BASE/out/radiusd/$f" "$REL/$f"
    echo "release asset: $f"
done

( cd "$REL" && find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%P\0' \
    | sort -z | xargs -0 sha256sum > SHA256SUMS )

echo "--- release/SHA256SUMS ---"
cat "$REL/SHA256SUMS"
