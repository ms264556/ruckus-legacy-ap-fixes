# Notices

## Licensing

This repository is dual-licensed by directory:

| Path | Licence | Why |
|---|---|---|
| `src/mips`, `src/ppc`, `src/arm`, `src/arm44`, `src/common` (kernel modules) | **GPL-2.0-only** | The modules declare `MODULE_LICENSE("GPL")` and link Linux kernel symbols (some GPL-only), so they are derivative works of the kernel. |
| everything else (`src/urlfilter`, `src/radiusd`, `src/rootfs-repair`, `scripts/`, `deploy/`, `docs/`, `tests/`, CI) | **MIT** | Userspace tools, scripts and documentation. |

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

The `rootfs-repair-arm` release file is linked against liblzma from
[XZ Utils](https://tukaani.org/xz/) 5.6.4 (0BSD) and musl. Their licence texts
are published beside it as `COPYING.xz` and `COPYRIGHT.musl`. `rootfs-repair.wasm`
is the same source linked against liblzma and
[wasi-libc](https://github.com/WebAssembly/wasi-libc) (Apache-2.0 with LLVM
exception, MIT and BSD parts), as bundled with Zig 0.14.1; its licence text is
`LICENSE.wasi-libc`.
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

`rootfs-repair` (`src/rootfs-repair`) is the one tool here that rebuilds a
firmware image. It works on a stock image the owner supplies and holds, on the
owner's own AP; no image, rebuilt or stock, is published by this repository or
its releases. Its image layout comes from the public description in
[`ms264556/ruckus_ap_firmware_mod`](https://github.com/ms264556/ruckus_ap_firmware_mod);
the code is an independent implementation and shares none of that project's source.

## Affiliation

This project is not affiliated with or endorsed by Ruckus Networks, CommScope,
or any related entity. "Ruckus" and model names are used only to identify the
hardware the fixes apply to.

## Warranty

Running these modules writes to kernel memory on your access points. They are
provided without warranty of any kind. Use only on hardware you own, and read
the source — it is short — before loading anything.
