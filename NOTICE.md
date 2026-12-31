# Notices

## Licensing

This repository is dual-licensed by directory:

| Path | Licence | Why |
|---|---|---|
| `src/mips`, `src/ppc`, `src/arm`, `src/arm44`, `src/common`, `src/dpi/rmc_dpi_*.c` (kernel modules) | **GPL-2.0-only** | The modules declare `MODULE_LICENSE("GPL")` and link Linux kernel symbols (some GPL-only), so they are derivative works of the kernel. |
| `src/dnsmasq` (a change to dnsmasq) | **GPL-2.0-only OR GPL-3.0-only** | As dnsmasq itself. |
| everything else (`src/urlfilter`, `src/radiusd`, the rest of `src/dpi`, `scripts/`, `deploy/`, `docs/`, `tests/`, CI) | **MIT** | Userspace tools, scripts and documentation. |

See [`LICENSE`](LICENSE) (MIT) and [`src/LICENSE`](src/LICENSE) (GPL-2.0-only).

## Third-party code in the release

The `iperf3-<arch>` release files are static builds of upstream
[iperf3](https://github.com/esnet/iperf) 3.21 (BSD-3-Clause, © The Regents of
the University of California) linked against [musl](https://musl.libc.org/)
(MIT), as bundled with Zig 0.14.1. Their licence texts are published beside them
as `LICENSE.iperf3` and `COPYRIGHT.musl`.

The `rmc-radiusd-<arch>` release files are static builds of upstream
[hostapd](https://w1.fi/hostapd/) 2.11 (BSD-3-Clause, © Jouni Malinen and
contributors), changed by `src/radiusd/apply-patches.py` and with this
repository's guest-pass roles (`src/radiusd/guest`, MIT) linked in, linked against
[wolfSSL](https://www.wolfssl.com/) 5.7.6 (GPL-2.0-or-later, © wolfSSL Inc.) and
musl. wolfSSL's licence makes each binary GPL-2.0-or-later as a whole; its
complete corresponding source is published beside it as `rmc-radiusd-src.tar.xz`,
with the licence texts `COPYING.hostapd`, `COPYING.wolfssl` and `COPYRIGHT.musl`.

The `iptables-<arch>` release files are static builds of upstream
[iptables](https://www.netfilter.org/projects/iptables/) 1.8.11
(GPL-2.0-or-later, © the netfilter project), unchanged, linked against musl.
The source is published beside them as `iptables-src.tar.xz`, the build script is
`scripts/build-iptables.sh`, the licence text `COPYING.iptables`.

The `dnsmasq-<arch>` release files are static builds of upstream
[dnsmasq](https://thekelleys.org.uk/dnsmasq/doc.html) 2.93 (GPL-2.0-only OR
GPL-3.0-only, © Simon Kelley), changed by
`src/dnsmasq/bind-to-interface.patch`, linked against musl. The complete
corresponding source, with the change and the build script, is published beside
them as `dnsmasq-src.tar.xz`, the licence text as `COPYING.dnsmasq`.

No other third-party code is distributed.

## No vendor code is redistributed

These modules are original source. They ship **no** Ruckus or vendor binaries,
no vendor `wlan.ko`, and no vendor headers. The module's `struct module`,
`.modinfo` and vermagic are reconstructed in `wlan_fils.c` from the public
kernel ABI; the byte signatures in the rule tables are constants derived by
static analysis of drivers running on hardware the authors own. Nothing in this
repository contains or derives from Ruckus source code.

The modules patch a few instruction words of the **already-loaded** stock driver
in RAM at runtime, or add kernel hooks beside it. They do not modify, repackage or redistribute any firmware
image, and the on-flash driver is left untouched (a reboot restores stock).

## Affiliation

This project is not affiliated with or endorsed by Ruckus Networks, CommScope,
or any related entity. "Ruckus" and model names are used only to identify the
hardware the fixes apply to.

## Warranty

Running these modules writes to kernel memory on your access points. They are
provided without warranty of any kind. Use only on hardware you own, and read
the source — it is short — before loading anything.
