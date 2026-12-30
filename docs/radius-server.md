# rmc-radiusd: enterprise sign-ins checked on the AP

`scripts/build-radiusd.sh` builds `rmc-radiusd-<arch>`: hostapd 2.11's RADIUS and
EAP server (`driver=none`, no radio), statically linked against wolfSSL 5.7.6
(its hostapd profile, with MD4 and DES for MSCHAPv2) and musl with the same pinned
Zig. The build needs autoconf, automake and libtool for wolfSSL. An
AP runs it to check WPA2/WPA3-Enterprise usernames and passwords itself, so
sign-ins keep working while the controller is unreachable: PEAP/MSCHAPv2,
TTLS/PAP, TTLS/MSCHAPv2 and TTLS/EAP-MSCHAPv2. `src/radiusd/apply-patches.py`
changes three things in hostapd:

* phase-2 names match without a `DOMAIN\` prefix and ignoring ASCII case;
* TTLS/PAP is checked against a stored NT hash, so the users file holds no
  plaintext passwords;
* the server binds 127.0.0.2 only. SmartZone 2.x, 3.x and 5.1 send RADIUS over
  TCP when the server is exactly 127.0.0.1, and nothing off the AP can reach it.

| File | CPU | Size | Proven on |
|---|---|---|---|
| `rmc-radiusd-arm` | ARMv7 little-endian | 766 KB (384 KB `.gz`) | R560 (7.2), R760 (7.1.1) |
| `rmc-radiusd-mips` | MIPS32r2 big-endian | 1.12 MB (435 KB `.gz`) | R500 (5.2.2), H500 (3.6.2), ZF7372, ZF7962 (2.6) |
| `rmc-radiusd-ppc` | PowerPC 440 class, big-endian | 952 KB (445 KB `.gz`) | R700 (5.1.1) |

TLS 1.3 and ChaCha20/Poly1305 are left out (PEAP and TTLS run TLS 1.2 with AES), and each
`rmc-radiusd-<arch>.gz` is the binary gzipped with zopfli, for APs that keep it compressed on
flash and unpack it with `gunzip` or zlib's `minigzip`.

The same binary also checks guest passes: see [guest-passes.md](guest-passes.md).
It also signs clients in while the controller is away: see [offline-sign-in.md](offline-sign-in.md).

## Source and licence

wolfSSL is GPL-2.0-or-later, so each `rmc-radiusd-<arch>` is too, as a whole. The
script downloads the pinned hostapd and wolfSSL releases, removes every file the
build does not compile (other platforms, assembly, tests, unused C files; every
header and build file stays), packs the result with its own script and patches as
`rmc-radiusd-src.tar.xz` (about 2.7 MB), and then builds from exactly those trees,
so the archive is complete corresponding source by construction. The builds are
byte-for-byte reproducible.
