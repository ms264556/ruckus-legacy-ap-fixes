# ruckus-legacy-ap-fixes

Fixes and small tools for Ruckus access points whose firmware is no longer
updated. Nothing here changes the firmware image: the fixes live in RAM, and a
reboot without the start script brings back the stock behaviour.

- [Driver and mesh fixes](#driver-and-mesh-fixes): one kernel module per CPU type
- [Tools that run on the AP](#tools-that-run-on-the-ap): programs the old firmware lacks
- [Install the fixes](#install-the-fixes)
- [Verify a download](#verify-a-download)
- [Build from source](#build-from-source)

## Driver and mesh fixes

| What goes wrong | Fix | Affected firmware |
|---|---|---|
| A 2.6 AP cannot mesh to a 7.x root. The root refuses it with "Rx MCS set mismatch". | [mcs-htcap](docs/mcs-htcap.md) | 2.6 on MIPS and PowerPC |
| Frames received over the mesh arrive corrupted. | [mesh-vlan-rx](docs/mesh-vlan-rx.md) | some MIPS and ARM drivers |
| An AP cabled to a mesh AP on 3.6 drops and re-takes its uplink every 1-2 seconds, in bursts. | [mesh-gari](docs/mesh-gari.md) | 3.6 (load it on the 3.6 AP) |
| Clients on an isolated network cannot reach an allowed Wi-Fi device on the same AP. | [listed-wifi](docs/listed-wifi.md) | ZoneDirector 9.12.3 to 10.5.1, Unleashed 200.15 |
| A guest who has not signed in gets no page while the AP has another controller than a ZoneDirector. | [guest page](docs/guest-passes.md) | ZoneDirector 9.12.3 |

All fixes for a CPU and kernel are in one module. It checks what the running firmware
needs, applies only that, and refuses to load when there is nothing to fix, so it
is safe to try on any AP of the right type.

Pick the module by CPU and kernel (`uname -m` and `uname -r` on the AP):

| Module | CPU | Kernel | Example APs | Fixes |
|---|---|---|---|---|
| `wlanpatch-mips.ko` | MIPS, big-endian | 2.6.32.24 | ZF7372, ZF7962, H500, R500 | mcs-htcap, mesh-vlan-rx, mesh-gari, guest page, listed-wifi |
| `wlanpatch-ppc.ko` | PowerPC | 2.6.32.24 | ZF7982, R700 | mcs-htcap, mesh-gari, listed-wifi |
| `wlanpatch-arm.ko` | ARMv7 | 3.14.43 | R510, R610, R710 | mesh-vlan-rx, mesh-gari, listed-wifi |
| `wlanpatch-arm44.ko` | ARMv7 | 4.4.60 | R730 | mesh-gari (loads, but [not proven to help](docs/mesh-gari.md#tested)), listed-wifi |

mcs-htcap and mesh-vlan-rx rewrite a few instructions of the loaded `wlan.ko`.
Each one is found by a byte signature and checked against the expected stock
instruction before it is changed. mesh-gari and listed-wifi change no driver code; they
add bridge hooks. The guest page changes none either: it stands in front of the
function that sends redirected web requests to the controller.

## Tools that run on the AP

Static programs for MIPS, PowerPC and ARM (`<name>-mips`, `-ppc`, `-arm`). They
are made to be copied and started by a controller, and each has its own page:

| File | What it is for |
|---|---|
| [`iperf3-<arch>`](docs/iperf3.md) | speed tests between APs, for firmware without iperf3 |
| [`rmc-urlfilter-<arch>`](docs/url-filter.md) | answers the firmware's web filter where the category agent is missing |
| [`rmc-dpi-shim-<arch>.so`](docs/url-filter.md#the-dpi-shim) | lets the 3.6 web filter run on APs with little memory |
| [`rmc-radiusd-<arch>`](docs/radius-server.md) | checks enterprise Wi-Fi sign-ins on the AP, so they work without the controller |
| [`rmc-radiusd-<arch>`](docs/offline-sign-in.md), as `lwac` | keeps the Wi-Fi of an AP on ZoneDirector or Unleashed firmware working without the controller |
| [`rmc-radiusd-<arch>`](docs/guest-passes.md), as `guestd` or `portal` | checks guest passes on the AP while the controller is unreachable |

## Install the fixes

You need a root shell on the AP and a way to copy files to it.

1. Download `ruckus-legacy-ap-fixes-<arch>-<version>.tar.gz` from the
   [releases](https://github.com/ms264556/ruckus-legacy-ap-fixes/releases). It
   holds the module, `hook.sh` and `manifest.env`.
2. Unpack it into `/writable/ruckus-ap-fixes/` on the AP. `/writable` survives
   reboots and firmware upgrades.
3. Install the start script, which loads the module at every boot, and run it
   once:

   ```sh
   cp /writable/ruckus-ap-fixes/hook.sh /writable/data/scripts/start/00-ruckus-ap-fixes
   chmod 755 /writable/data/scripts/start/00-ruckus-ap-fixes
   sed -i "s/^FIRMWARE=.*/FIRMWARE=$(cut -d' ' -f1 /etc/version)/" /writable/ruckus-ap-fixes/manifest.env
   /writable/data/scripts/start/00-ruckus-ap-fixes start
   ```

   The `sed` line names the firmware the AP runs now. Repeat it, and the start
   script, after a firmware upgrade.

4. SmartZone 5.2.2.0.2132, 6.1.2 and 7.x and Unleashed 200.15 empty that folder at
   every boot, unless you run this in the AP's CLI. Older firmware does not know
   the command and keeps the folder.

   ```
   set debug-scripts-persistent enable
   ```

5. Check the result with `dmesg | grep -e wlanpatch -e mesh-gari` and
   `cat /writable/ruckus-ap-fixes/hook.log`. "No such device" means this firmware
   needs none of the fixes.

The start script loads the module only if the kernel version and the module's
SHA-256 match `manifest.env`. If the AP goes down while the module is loading,
the script does not try again. If it goes down within five minutes after that,
three starts in a row, the script leaves the stock driver too. `hook.log` says
so, and `reboot` in the AP's CLI gives the module one more try. Restarts you
order do not count, and neither do power cuts, except on PowerPC. One case does count: on
SmartZone 3.6.2, an AP set back to factory settings and set back again within about 90
seconds of the restart.

The hook knows an ordered restart by the text the firmware notes for it. Some of these
texts were seen on APs, among them ZoneDirector 9.12.3's `Receives reset command from ZD`;
the others were read in the firmware and not yet seen on an AP.

`FIRMWARE=` in `manifest.env` limits the module to the firmware versions you
name there, separated by commas, for example `FIRMWARE=9.12.3.0.166`. On any
other version the script leaves the stock driver as it is, so a firmware
upgrade cannot start with a module that was never tried on it. `5.2.2.0.*`
names every build of a release and needs all four numbers. Empty, as in the
release, means none.

To remove the fixes, delete the start script and `/writable/ruckus-ap-fixes`,
then reboot. `rmmod wlanpatch` undoes most of them without a reboot; the
mesh-vlan-rx change on MIPS stays until the AP restarts.

## Verify a download

GitHub Actions builds every file from this repository and signs a record of the
commit and workflow run it came from:

```sh
gh attestation verify wlanpatch-mips.ko --repo ms264556/ruckus-legacy-ap-fixes
sha256sum -c --ignore-missing SHA256SUMS
```

## Build from source

The modules need only a stock cross toolchain, with no vendor code or kernel
tree. On Ubuntu 24.04, as CI uses:

```sh
sudo apt install gcc-mips-linux-gnu gcc-powerpc-linux-gnu gcc-arm-linux-gnueabi python3
for arch in mips ppc arm arm44; do ARCH=$arch ./scripts/build.sh; done
./scripts/package.sh      # dist/<arch>/ bundles and dist/SHA256SUMS
```

The same toolchain always produces the same bytes; another compiler version does
not. The tools have their own scripts (`scripts/build-iperf3.sh`,
`build-urlfilter.sh`, `build-iptables.sh`, `build-dnsmasq.sh`, `build-arp-relay.sh`, `build-gate.sh` and `build-radiusd.sh`), which download a pinned Zig.

| Path | Contents |
|---|---|
| `src/mips`, `src/ppc`, `src/arm`, `src/arm44` | the module for each CPU and kernel |
| `src/common` | the patching and the bridge hooks they share |
| `src/urlfilter`, `src/radiusd`, `src/dnsmasq`, `src/arp-relay`, `src/gate` | the tools' own sources and patches |
| `deploy` | the start script and its manifest |
| `docs` | one page for each fix and tool |
| `tests` | tests for the bridge hooks and the guest-pass roles |

## Release

The file that is released is the one that ran on the APs. Another compiler gives
other machine code from the same source, so a local build does not count.

1. Push to `main` and wait for the workflow. It lists the files whose hash is not
   in `tested.sha256`.
2. Download that run's files, put them on the APs and run the cases there. Read
   the hash on the AP.
3. Enter each hash in `tested.sha256` with the APs it ran on. A file that ran on
   no AP gets `not-run` and the reason, or `not-run:<sha256>` when it has not
   changed since a release.
4. Write `docs/release-notes.md`, push, and tag when the workflow is green. The
   workflow makes the release only if every hash agrees
   (`scripts/check-tested.sh --release`).

## Licences

The kernel modules are GPL-2.0-only. The tools' sources, scripts and docs are
MIT. The released `iperf3` and `rmc-radiusd` files include other projects' code
under their own licences, which ship beside them. `iptables` and `dnsmasq` are
GPL, with their source in `iptables-src.tar.xz` and `dnsmasq-src.tar.xz`; `rmc-radiusd` is
GPL-2.0-or-later as a whole, with its source in `rmc-radiusd-src.tar.xz`. See
[NOTICE.md](NOTICE.md) for the details.

No Ruckus firmware or code is redistributed. This project is not affiliated with
or endorsed by Ruckus Networks or CommScope.
