# WPA3-SAE pass-through on legacy Ruckus AP firmware

Feasibility study, 2026-12-25. Can a `wlanpatch` runtime edit let a third-party
LWAPP controller (which is the WPA3 authenticator) run WPA3-SAE on AP firmware
lines that were built without it? Scope: the AP side only — the controller
already drives SAE Commit/Confirm, the 4-way handshake with AES-CMAC and
KDF-SHA256, and the key install, because it does so today on 10.5.1.

Evidence tags: **[F]** read from firmware, **[E]** shown in emulation (Unicorn on
the real driver bytes, `tests/sae-passthrough/`), **[I]** inferred, **[O]** open.

Drivers analysed (SHA-256 of the vendor `wlan.ko`):

| build | CPU | models | sha256 (12) |
|---|---|---|---|
| ZD 10.1.2.0.318 scorpion | MIPS BE | R500 R600 R310 T300 | `4c95ef6aa751` |
| ZD 10.1.2.0.318 wasp (11n) | MIPS BE | ZF7372 ZF7352 ZF7055 R300 | `d8595bbcaec7` |
| ZD 10.1.2.0.318 11ac-wasp | MIPS BE | H500 | `f42c30b57683` |
| ZD 10.1.2.0.318 ppc | PPC BE | ZF7782 ZF7982 R700 | `6f6e0fb9a5a0` |
| ZD 10.1.2.0.318 qca | ARM LE | R710 R610 T710 | `d11a5af1d971` |
| ZD 10.1.2.0.318 dakota | ARM LE | R510 H510 H320 | `0524b678d8be` |
| Unleashed 200.7.10.202.145 scorpion | MIPS BE | R600 | `5090cb8b0ab0` |
| ZD 10.3.1.0.45 scorpion (control) | MIPS BE | R500 R600 | `f48939390eff` |
| ZD 10.3.1.0.45 ppc (control) | PPC BE | R700 | `815e1cc2499e` |
| ZD 10.5.1.0.282 scorpion (reference) | MIPS BE | R600 | `93fdbc159928` |

## 1. Verdict per firmware line × CPU family

WPA3 needs five AP-side stages to all work. Stage a (forward the client's SAE
auth up to the controller) is the headline blocker and is **proven in emulation**.
Stages b–e are the rest. "driver" = `wlan.ko`, which `wlanpatch` can edit;
"userland" = `apmgr`/`hostapd`/`librsm`, which it cannot.

| line × CPU | a. forward SAE auth up | b. beacon RSN AKM:8 + PMF | c. assoc accepts AKM:8 | d. PMF/BIP/IGTK | e. userland strips AKM | verdict |
|---|---|---|---|---|---|---|
| **ZD 10.1.2 MIPS scorpion** | dropped [F]; **5 edits** [F][E] | driver builds it; emits `:6` for keymgt bit 0x100; **1 rodata edit** [F] | `parse_rsn` rejects `:8`; **1 edit** [F] | present since 9.9.1; setparam 0xb3 + IGTK setkey work, not AKM-conditional [F] | apmgr does **no** AKM validation (log-only string) [F] | **patchable, 7 small edits** |
| **ZD 10.1.2 MIPS wasp (11n)** | dropped [F]; **5 edits** [F][E] | as scorpion [I] | as scorpion [I] | as scorpion [I] | as scorpion [F] | **patchable, ~7 edits** |
| **ZD 10.1.2 MIPS 11ac-wasp (H500)** | dropped [F]; **5 edits** [F][E] | as scorpion [I] | as scorpion [I] | as scorpion [I] | as scorpion [F] | **patchable, ~7 edits** |
| **ZD 9.12.3 MIPS (zf7762 image)** | dropped [F]; **5 edits** [F][E] | `ieee80211_add_wpa`; **1 rodata edit** [F][E] | `parse_rsn` rejects `:8`; **1 edit** [F][E] | not AKM-conditional [F] | apmgr passes it [F] | **patchable, 7 edits** (section 9); runs on a ZF7962 |
| **ZD 10.1.2 PPC (ZF7782/7982/R700)** | dropped [F]; **3 edits** [F] | no `:8` in `setup_rsn_ie` rodata [F]; rodata edit [I] | no `:8` in `parse_rsn` [F]; edit [I] | present [I] | as scorpion [I] | **patchable, ~5 edits** [O emul] |
| **ZD 10.1.2 ARM qca (Wave 2, R710/R610)** | dropped [F]; **3 edits** [F] | `setup_rsn_ie`/`parse_rsn` SAE path not located [O] | not located [O] | present [I] | apmgr does no AKM validation [I] | **stage a patchable (3 edits); b/c open** |
| **ZD 10.1.2 ARM dakota (R510/H510)** | dropped [F]; **3 edits** [F] | not located [O] | not located [O] | present [I] | [I] | **stage a patchable (3 edits); b/c open** |
| **Unleashed 200.7 MIPS R600** | dropped [F]; **5 edits** [F][E] | `00 0F AC 06` -> `:08` [F][E] | `sae_parse_2007` [F][E] | present [I] | [I] | **patchable, 7 edits + 3 `ft-sae` edits (bit `0x400`)** [E] (section 12) |
| **ZD 10.3.1 MIPS scorpion** (control) | **already forwarded** [F][E] | `:8` in `parse_rsn` b03c/b0ec [F] | handled [F] | present [F] | n/a | **no patch needed** |
| **ZD 10.3.1 PPC R700** (control) | **already forwarded** [F] | `:8` in `parse_rsn` aea0 [F] | handled [F] | present [F] | n/a | **no patch needed** (confirms survey) |

The survey's feature timeline is confirmed: SAE support (the `[AUTH] AUTH is
SAE, handle locally` path and the `00-0F-AC:8` AKM selector) is **absent in
10.1.2 and Unleashed 200.7, present from 10.3.0** on every CPU family checked.
`grep -c key_mgt_sae` = 0 on all 10.1.2 builds and 200.7, = 1 on both 10.3.1
builds [F].

## 2. Stage a — the Authentication receive path (the blocker)

In `ieee80211_input()`, tunnelled mode, management subtype `0xb0`
(scorpion 10.1.2 `.text` 0x1c3f8–0x1cd98) [F]:

```
0x1c408  lw a0,0xa4(skb) ; sltiu v0,a0,0x1e      skb->len < 30 -> "[AUTH] too short", discard
0x1c464  alg = le16(hdr+0x18) -> s3 ; seq(+0x1a) -> v1 ; status(+0x1c) -> s5
0x1c4a8  beqz s3 / li v0,0x80 ; bne s3,v0 ...     alg 0 (open) or 0x80 (LEAP), seq==1 ->
          -> "AUTH is open/leap, handle locally" -> vap recv_mgmt -> j 0x1c698 (forward)
0x1c570  bnel s3,2 ...                            alg 2 (FT) -> "AUTH is FTAA, handle locally" -> forward
0x1c620  <everything else>  "[AUTH] AUTH frame, alg=%u" -> ieee80211_discard_mac ;
          0x1c688 lw v0,0x1cc(vap) ; addiu v0,1 ; j 0x1cd94 (free) ; sw v0,0x1cc(vap)
0x1c698  andi v0,v0,0x3fff (v0 = ni->associd) ... -> net80211_tac_xmit_to_ac_stamgr(skb)
```

alg 3 (SAE) falls into the `0x1c620` discard: **it is counted and freed, never
forwarded** [F]. 10.5.1 of the same family inserts, just before that discard,
`li v0,3 ; bnel s3,v0,drop` → `[AUTH] AUTH is SAE, handle locally` → `recv_mgmt`
→ forward [F]. The SAE recv_mgmt handler only does `dup_bss` if needed, stamps
the node auth-alg and `ni_flags |= 0x20`, and `notify_ccd_event(ni,2)`; it does
no crypto — the controller does that [F].

### The MIPS patch (5 edits, one 20-byte window)

The five words at the start of the `alg=%u` discard setup are rewritten in place
into a cave that routes `alg==3` to the same forward label open/FT use, and
leaves the count-and-drop tail intact for every other algorithm. The stock words
carry no relocation [F]:

| off in window | stock | patched | meaning |
|---|---|---|---|
| +0x00 | `7c420580` | `24020003` | `li v0,3` |
| +0x04 | `50400019` | `5262001c`* | `beql s3,v0,<forward>` (*displacement per build; s3 is register 19 — `5062001c` would test v1, the sequence number, see the device runs) |
| +0x08 | `8e0201cc` | `9642/9622 0046`† | `lhu v0,0x46(ni)` delay slot: ni->associd (†ni=s2 scor/11ac/u7, s1 wasp) |
| +0x0c | `56600004` | `10000017`* | `b <count tail>` |
| +0x10 | `24020001` | `8e0201cc` | `lw v0,0x1cc(vap)` delay slot: reload the drop counter |

The two branch displacements are relative to the block, so the same on every build (`0x1c` to the forward
label, `0x17` to the count tail); the per-build word is the `lhu` with the build's ni register. The module
(section 8) finds the block by a 24-byte signature that starts one word earlier, at the stock `lhu v0,0x46(ni)`,
and has one rule per ni register; it does not read the driver's SHA-256. Each 10.1.2/200.7 MIPS file: one match
[F]. The five-word block is **absent in 10.5.1** (recompiled) and **present but dead in 10.3.1** (alg 3 is taken
out earlier); the module's 24-byte signature matches neither, so nothing is written there [E].

ARM (qca/dakota) — alg = `sl`, seq = `r0`, ni/skb = `r6`/`r4`; 3 edits [F]:
```
10bc8  e5953158 -> e35a0003   cmp sl,#3
10bcc  e3130501 -> 0affff7a   beq <forward>   (dakota: 10bdc/10be0/10be4, same shape)
10bd0  0a000014 -> ea000014   b   <count-and-drop>
```
PPC (10.1.2 R700) — alg = `r7`, ni = `r27`; 3 edits [F]:
```
11aa4  801f0158 -> 2f870003   cmpwi cr7,r7,3
11aa8  74080040 -> 419efe84   beq cr7,<forward 1192c>
11aac  41820030 -> 48000030   b   <count-and-drop 11adc>
```
These reuse non-relocated words; the lost side effect in every case is the
`alg=%u` debug line for dropped frames. Counting and dropping are unchanged.

### Proven in emulation [E]

`tests/sae-passthrough/` runs each build's real auth-dispatch bytes under
Unicorn on crafted Authentication frames, as shipped and patched. Result matrix
(`stock/patched`, F=forwarded to controller, D=counted+dropped):

```
build                                    alg: 0    1    2    3    4
zd-10.1.2 scorpion / wasp / 11ac-wasp         F/F  D/D  F/F  D/F  D/D
unleashed-200.7 scorpion                      F/F  D/D  F/F  D/F  D/D
zd-10.3.1 scorpion (control, no patch)         F    D    F    F    D
zd-10.5.1 scorpion (reference, no patch)       F    D    F    F    D
```

So: alg 3 flips **drop → forward** on exactly the blocking builds; alg 0 (open),
2 (FT) stay forwarded and alg 1 (shared-key) and 4 (unknown) stay dropped; the
control builds already forward alg 3. Truncated (24/28-byte), body-less and
over-long alg-3 frames are handled without leaving the fixture or crashing [E].

## 3. Stages b–e (the rest of WPA3), scorpion 10.1.2 [F]

- **b. Beacon/probe RSN IE.** Built by the driver (`ieee80211_setup_rsn_ie`
  0x29da0), not hostapd, for a tunnelled WLAN [F]. It emits one AKM selector per
  configured key-mgmt bit at `bss+0xdc`, copied from a `.rodata` table: bit
  `0x100` → `0x3aec` = `00 0F AC 06`. apmgr sets bit `0x100` for AKM PSK when the
  VAP PMF byte is 2 [F]. **Edit:** the 4 rodata bytes at `.rodata+0x3aec`
  `00 0f ac 06` → `00 0f ac 08`, so that keymgt bit `0x100` advertises SAE. The
  PMF bits of the RSN caps (`bss+0xe0`, emitted at 0x2a028) are driven by
  setparam `0xb3`: val 1 sets MFPC (0x80), val 2 sets MFPR|MFPC (0xc0) [F]. The
  module core scanned by the engine includes `.rodata`, so a masked signature
  there plus a 4-byte edit fits the current one-shot model.
- **c. Association.** `ieee80211_parse_rsn` (0xa758) matches each AKM suite in
  the client's RSN IE against a fixed accept-set (ori-immediates 0xaa70–0xaadc:
  types 1–6 and the `0050f2` pair) and ANDs the result with the configured
  allowed set (`bss+0xc`). `00-0F-AC:8` is **not** in the set → status 43 [F].
  **Edit:** repoint one compare constant to `00-0F-AC:8` → the keymgt index whose
  bit is `0x100` (the `:6` slot; `:6`/BIP-as-AKM is not offered by this
  controller). [F located, I designed, O not emulated]
- **d. PMF / BIP / IGTK.** Present since 9.9.1. `is_pmf_enabled` keys on
  `bss+0xe0 & 0x80` plus the station's copied RSN caps at `ni+0xe0`; IGTK install
  is `setkey` ioctl 0x8be2 with cipher 8 (BIP), key index 4/5, **not
  AKM-conditional** [F]. The PTK install (Update Mobile Param, CCMP) likewise
  does not depend on AKM [F]. So no driver change is needed here.
- **e. Userland.** apmgr performs **no** AKM validation — the `"AKMP is not
  valid"` string is one entry in a status-code→string decoder whose only caller
  is event logging [F]. apmgr installs MAC+keys and logs whatever code it is
  handed. The DoS pre-filter `tac_verify_dos_80211_mgmt` is a per-VAP rate
  limiter bucketed only by subtype; it never reads the auth algorithm [F]. So
  nothing in userland strips or rejects AKM 8 — the whole gate is the driver.

## 4. What a controller must do differently for 10.1.2

- **Add WLAN** AKM field is **1 byte** at offset 44 (10.5.1: 4 bytes). The old
  AP encodes PSK as bit `0x08`; there is no SAE bit. Send AKM = `0x08` **and**
  set the VAP-element PMF byte (value offset 120) = 2 (required). apmgr then
  raises keymgt bit `0x100` and the RSN-caps MFPR/MFPC bits — which, with the
  rodata edit, makes the driver advertise `00-0F-AC:8` + MFPR [F/I].
- Send **Update WLAN IGTK** (cipher 8, key index 4) as for a PMF WPA2 WLAN; the
  driver installs it independently of AKM [F].
- Then run SAE and the 4-way handshake exactly as for a 10.5.1 R600: the forwarded
  SAE frames arrive via the patched receive path; the PTK goes down in Update
  Mobile Param with CCMP, which the driver installs regardless of AKM [F].
- A controller **cannot** do this without the driver patch: no ioctl/iwpriv/
  rkscli path can make `setup_rsn_ie` emit `:8` (the rodata selector table has
  no SAE entry) [F]. It *can* raise MFPR/MFPC raw via setparam `rsncaps` (0x16)
  and PMF (0xb3) over the LWAPP remote CLI, but that only covers stage d/PMF.

## 5. Security impact of the patch

The receive edit makes the driver forward attacker-controllable SAE
Authentication frames (alg 3) to the controller instead of dropping them. This
is the same exposure the controller already accepts for open and FT auth, and
the controller rate-limits per station (`LwappStationRateLimit`: 32 burst / 8 per
second by transmitter) and per source (`LwappSourceRateLimit`); the AP's own
`tac_verify_dos_80211_mgmt` rate cap still applies to the generic mgmt bucket
[F]. The edit **bypasses no length or bounds check**: the `skb->len < 30`
too-short test at 0x1c408 runs before the dispatch and is untouched, and a
malformed/short alg-3 frame is forwarded (or dropped) without a crash [E]. The
discard counter path is preserved for every non-forwarded algorithm. The `:8`
rodata and `parse_rsn` edits change only which AKM the AP advertises/accepts;
they do not weaken cipher or MIC handling (SAE's KDF and MIC live on the
controller). No new attacker-reachable write primitive is introduced.

## 6. Device validation plan (lab, not run here)

Prereqs: a ZF7372 (wasp) joined to a real ZoneDirector 10.1.2 container, and an
R700 on 10.3.1 as the already-working control. Do **not** touch lab devices from
this study; this is the runbook for whoever does.

1. **Load the patch.** `insmod wlanpatch-mips.ko wlan_base=… wlan_size=… sae=1` with base and size from
   `/proc/modules`, after unloading any `wlanpatch` already there (`deploy/hook.sh` does not pass `sae=1`).
   Confirm in the AP log: `wlanpatch: sae matched=3 written=7 already=0 failed=0`.
2. **Controller config.** Push a WPA3-SAE WLAN with the 10.1.2 encodings from §4
   (1-byte AKM = 0x08, VAP PMF byte = 2, Update WLAN IGTK cipher 8 index 4) plus
   the rodata/`parse_rsn` edits in the module. Confirm the beacon on air carries
   `RSN … AKM 00-0F-AC:8 … RSN-caps MFPR|MFPC` (capture, or `iwpriv wlanN get_ie`).
3. **Client join.** Associate a known WPA3-SAE client. Expect in the AP/driver
   log: `[AUTH] AUTH is SAE, status=…` is **not** printed (10.1.2 has no such
   string) but the frame is forwarded; on the controller, SAE Commit/Confirm
   exchanged, then the 4-way handshake and Update Mobile Param. A decrypted
   capture should match the 10.5.1 WPA3 join shape in `lwapp-stations.md §3`.
4. **What to watch for.** If the client is rejected at association with status 43
   ("invalid AKMP"), the `parse_rsn` accept-set edit (stage c) is wrong or the
   allowed-keymgt mask does not include the repointed bit. If it associates but
   never gets keys, re-check the IGTK/PMF path. If the beacon shows `:6` not
   `:8`, the rodata edit did not land (wrong offset/region in the live module).
5. **Control.** Repeat on the R700/10.3.1 with no patch to confirm the same
   controller config yields a WPA3 join unaided — isolating any failure to the
   10.1.2 AP side vs the controller.

## 7. Open items

- ARM 10.1.2 (qca/dakota): the `setup_rsn_ie`/`parse_rsn` SAE encodings were not
  located (no `00-0F-AC:8` constant, `parse_rsn` not a named symbol); stage a is
  3 edits [F] but stages b/c are **[O]**.
- PPC and Unleashed-200.7 stages b/c: edits designed by analogy, **not emulated**.
- `deploy/hook.sh` loads the module without `sae=1`: an AP gets the rule set only by hand so far.
- A failed SAE apply returns an error from `insmod` after the mesh-vlan-rx / mcs-htcap edits of the same load were
  written; those stay until reboot (they are the fixes the AP would have anyway).
- Whether the 10.3.1/10.5.1 controller's WPA3 MICs/KDF are byte-identical on
  10.1.2 is assumed (crypto is controller-side and firmware-independent) [I].

## 8. Implementation (Phase 1): the `sae-passthrough` MIPS rule set

Implemented in `src/mips/wlanpatch.c` on the existing one-word-edit engine
(`src/common/patch_engine.h`): verify stock, then write; recognise an
already-patched word; flush with `synci`. Seven edits across three sites:

- **stage a** (receive): a 24-byte window starting at the stock `lhu v0,0x46(ni)`
  that precedes the discard block. That first word is the per-build
  discriminator (ni = `s2` on scorpion/11ac-wasp/Unleashed-200.7, `s1` on wasp)
  *and* the associd load injected into the branch delay slot — so exactly one of
  the two receive variants matches a build. Five one-word edits.
- **stage b** (rodata): the RSN AKM selector table's first entry (the key-mgmt
  bit-0x100 slot) `00 0F AC 06` → `00 0F AC 08`. **Proven in emulation**
  (`tests/sae-passthrough/test_sae_rsn.py`) that this word has a *single reader*
  (`ieee80211_setup_rsn_ie`, the bit-0x100 path); the second `00 0F AC 06` in
  .rodata (0x3b20, the group-management-cipher suite) is a different word and is
  untouched; and a WLAN that does not set bit 0x100 emits a byte-identical IE.
- **stage c** (parse): the one AKM-accept compare constant `lui v0,0x6ac` →
  `lui v0,0x8ac` in `ieee80211_parse_rsn`, mapping a client's `00-0F-AC:08`
  to the internal index whose bit is 0x100. WPA2-PSK association is unchanged.

**Default: opt-in** via the `sae` module parameter (`insmod wlanpatch-mips.ko
… sae=1`), default off. Rationale: the stage-a receive edit is latent (an
unpatched controller never configures AKM 8, so it only matters once WPA3 is
asked for), but stages b/c **repurpose the live PSK-SHA256 (`:06`) key-mgmt
slot** — on a patched AP a WLAN that sets bit 0x100 advertises/accepts SAE
instead of PSK-SHA256. Shipping a partial set is pointless (WPA3 needs all
seven), so the whole set is gated behind one deliberate flag, and the AP is
WPA3-capable only when an operator who intends it opts in. **All-or-nothing**:
on a matching build all seven edits land or none do; on any other build nothing
is written and `insmod` succeeds (inert). Verified inert on 10.3.1 (native
SAE), 10.5.1 (recompiled) and Unleashed-200.7 (different parse/rodata layout):
the universal RSN selector table matches on every build, but the 10.1.2-specific
receive window and parse-constant site do not, so the "complete target" test
fails and no edit is written.

Status line (alongside the existing one):
`wlanpatch: sae matched=3 written=7 already=0 failed=0`.

### WPA2 WLANs on a patched AP — the one real regression

The only non-SAE behaviour the edit can change is a WLAN for which the
controller raises key-mgmt bit 0x100 (PSK-SHA256, i.e. a PMF-enabled WPA2-PSK
WLAN): its beacon would advertise `00-0F-AC:08` and its parser would accept a
client `:08` in that slot. Association still works — a WPA2-PSK client that also
offers plain `:02` associates on PSK (proven), and a pure PSK-SHA256 client is
simply no longer mapped to bit 0x100. **Controller contract:** on a patched
10.1.2 AP the controller must treat bit 0x100 as SAE-only — i.e. not enable the
PSK-SHA256 AKM / PMF-required on a WPA2-PSK WLAN. Since enabling the patch is
itself the operator's opt-in, and the controller must detect the patch before
offering WPA3 (below), this is enforceable on the controller.

### How the controller knows an AP is patched

The module reports its status in the AP log at insmod time
(`wlanpatch: sae matched=3 written=7 …`). A controller-visible probe over the
LWAPP remote-AP CLI: read `/proc/modules` (or `lsmod`) for a loaded
`wlanpatch` line, and read `/writable/ruckus-ap-fixes/hook.log` /`state`
(`confirmed=1`) written by `deploy/hook.sh`. A positive, confirmed read is the
gate: **offer WPA3-SAE on a 10.1.2 AP only when the module is loaded, confirmed,
and reports `sae … failed=0`.** On any other 10.1.2 AP the controller must not
expose WPA3 (its stock driver drops SAE auth, so a join would hang at
Authentication).

### What the controller sends for a WPA3 WLAN to a patched 10.1.2 AP

Offsets are the 10.1.2 encodings from `ControllerTesting/docs/firmware/
lwapp-zd-10.1.2.md` (real-capture [V] facts):

- **Add WLAN**: AKM field is **1 byte at offset 44** (10.5.1 uses 4 bytes).
  Send AKM = `0x08` (the PSK bit — there is no SAE bit in this encoding) **and**
  set the VAP-element **PMF byte at value offset 120 = 2** (required). apmgr then
  raises key-mgmt bit 0x100 and the RSN-caps MFPR|MFPC bits; with the rodata
  edit the driver advertises `00-0F-AC:08` + MFPR.
- **Update WLAN IGTK**: cipher 8 (BIP), key index 4 — as for a PMF WPA2 WLAN;
  the driver installs it independently of AKM.
- **PTK/CCMP**: Update Mobile Param as for a 10.5.1 R600 WPA3 join; the driver
  installs it regardless of AKM.
- Then run SAE Commit/Confirm and the 4-way handshake exactly as on 10.5.1;
  the forwarded SAE auth frames arrive via the patched receive path.

## Device run, 2026-12-26: ZF7372 (wasp), 10.1.2.0.318 - stage a FAILS on the device

Module of commit efee6f7 (sha256 d42dc763...81f6b), loaded by hand into tmpfs after `rmmod` of the boot-time module:
`insmod wlanpatch-mips.ko wlan_base=0xc07ca000 wlan_size=1131066 sae=1`. Driver sha256 d8595bbcaec7... (as the fixture).

- Passed: `wlanpatch: sae matched=3 written=7 already=0 failed=0`, no oops, BSSs stay up, WPA2 and open clients
  join on both bands. Stage b on air: the WPA3 VAPs read `get_keymgtalgs` 256 and `get_rsncaps` 192, an H510's scan
  table lists them `RSN AES AES SAE`; WPA2 VAPs unchanged (4 / 0, `PSK`). A reboot returns the stock driver.
- Failed: a Windows 11 WPA3-SAE client (MT7921) joins on neither band. Nothing of it reaches the controller (no
  data-channel frame from the AP in the capture). `80211stats`: every Authentication frame adds one to
  `rx w/ unsupported auth alg` (20 for one attempt on 2.4 GHz, 10 on 5 GHz). With `80211debug +auth +assoc +input`
  the driver prints, per frame, `[AUTH] process AUTH from <client> (VAP node)` then `(non-VAP node)`, and never the
  stock block's `[AUTH] AUTH frame, alg=`; then `station with aid 0 leaves`.
- Not explained. What is known: on wasp the rewritten block is entered only by the `bnel s3,v0` at 0x103f28; the
  forward label (0x104050) goes on with `andi v0,0x3fff ; beqz v0 -> 0x104238 (net80211_tac_xmit_to_ac_stamgr)`.
  `tests/sae-passthrough` stops at the forward label, with a zeroed VAP and node and every call stubbed, so nothing
  after the label and no state-dependent branch before it has been run; the `process AUTH from` message and the
  counter named `rx w/ unsupported auth alg` are not in the path section 2 describes and their code was not located.
  Next: find the `process AUTH from` reference and every writer of that counter in the wasp `wlan.ko`, and run the
  test with a node and VAP as the device has them (unassociated station, association id 0, protection required).

That run's conclusion stood until the cause was found (next section) and a client joined (the second run, below).

### Root cause (found 2026-12-26): the branch tested the sequence number

wasp `wlan.ko` `d8595bbcaec7`, `.text.ieee80211_input` (offsets within that section):

```
3e1c..3e64  alg -> s3, seq -> v1, status -> s5
3e60/3e6c   alg 0 or 0x80 with seq 1 -> 3e80 ... 3fc8 jalr vap recv_mgmt -> j 4050
3f28        bnel s3,2,3fd8 ; alg 2 -> 3f30 ... 3fc8 jalr vap recv_mgmt -> j 4050 (delay 3fd4: lhu v0,0x46(s1))
3fd8..3fe8  the five rewritten words          4044  addiu v0,1 ; j 474c ; sw v0,0x1cc(s0)   count and free
4050        andi v0,0x3fff ; beqz -> 4238 jalr net80211_tac_xmit_to_ac_stamgr(a0 = skb, s6)
```

The module wrote `0x5062001c` at 0x3fdc. That is `beql v1,v0,0x4050`: register 3, the sequence number, not
register 19 (`s3`), the algorithm. An SAE Commit has sequence 1 and a Confirm 2, so the branch never went and
every SAE frame took `b 0x4044`: counted at `vap+0x1cc` (`80211stats`: "rx w/ unsupported auth alg"; the AP's own
handler adds to the same counter at `ieee80211_recv_mgmt`+0x4388, which is why the name fits), freed, nothing
handed up, and no `AUTH frame, alg=` line because the rewrite removed that print. The correct word is `0x5262001c`.
All of the device's observations follow from the one word. The emulation had passed because the test assembled its
own, correct, words; it now reads them from `src/mips/wlanpatch.c` and, with the old word, fails as the device did
(SAE: drop, counter +1; open with sequence 3: forwarded).

Compared with a forwarding driver (10.3.1 scorpion `f48939390eff`, `ieee80211_input` 0x1ef44-0x1efdc): there alg 3
with any sequence goes `li v0,3 ; bnel s3,v0` -> `[AUTH] AUTH is SAE` -> the VAP's `recv_mgmt` -> the same forward
label. Its `recv_mgmt` SAE case (0x13978-0x13a54) takes a node (`dup_bss` or a reference), stores 3 in the node's
auth-algorithm byte, sets node flag 0x20, raises ccd event 2 and returns: no reply, no state. In 10.1.2 the node and
flag 0x20 are already made by `ieee80211_input` before the dispatch (0x3d5c-0x3dbc), and `recv_mgmt` must not be
called (it would count the frame and answer status 13). So the patch goes straight to the forward label; what it
does not do is the ccd event and the algorithm byte, which stays as the node had it (0 for a new node; nothing in
10.1.2 knows 3). Downwards, `net80211_tac_xmit_to_sta` sends any management frame from the controller as it is
(0xcc-0x40c; only Deauthentication and Disassociation get the protected bit), so SAE Commit and Confirm replies
need nothing. At association, after `parse_rsn`, the only management-protection test is "MFP Violation"
(`recv_mgmt` 0x56bc-0x56e8: the BSS requires it and the station is not capable, or the station requires without
being capable); nothing there depends on the key management.

### What the tests now run

`tests/sae-passthrough/test_sae_passthrough.py` starts at the node flag update, with a node, its VAP, the debug
word and the counter in memory, and runs to the `jalr net80211_tac_xmit_to_ac_stamgr`, checking its argument is the
frame, which calls were made on the way and what was counted: SAE with sequence 1, 2, 3, several status codes, with
and without an association id, debug on and off; every other algorithm and sequence against the shipped driver;
and each prefix of the five writes (the receive path may run between them, on load and on unload).

`rmmod` now puts the seven stock words back (the first module left them in the driver).

## Device run, 2026-12-26 (second): ZF7372 (wasp), 10.1.2.0.318 - WPA3 clients join

Module of commit 33c7b19 (sha256 c0baee9c5197...4100, built with scripts/build.sh, Debian gcc 14.2), loaded by hand from
tmpfs after `rmmod` of the module the AP loads at boot (an older `wlanpatch`, matched=0):
`insmod /tmp/wlanpatch-mips-sae.ko wlan_base=0xc07ca000 wlan_size=1131066 sae=1` ->
`wlanpatch: sae matched=3 written=7 already=0 failed=0`, no oops, the four BSSs stay up.

| step | result | what was seen |
|---|---|---|
| load: old module out, this one in with `sae=1` | pass | `sae matched=3 written=7 already=0 failed=0`, no oops, BSSs up |
| controller detects the patch, adds the WPA3 WLAN | pass | "reports its driver's SAE patch as Patched" 56 s after the load; both radios `get_keymgtalgs` 256, `get_rsncaps` 192 |
| WPA3 client, 5 GHz (Windows 11, MT7921) | pass | on the AP's BSSID; controller "completed SAE (group 19)", 4-way handshake with key management SAE; ping 64/64 over 65 s |
| WPA3 client, 2.4 GHz | pass | the same; ping 64/64 |
| reconnect | pass | leave and join again on each band, SAE completed each time, ping 64/64 and 63/63 |
| management frame protection | pass | the AP's station list has the client with `PMF`, `RSN AES AES Unknown` (the slot's name in this release) |
| WPA2 and open on the patched AP | pass | both bands, ping 64/64 each |
| counters and log | pass | `rx w/ unsupported auth alg` stays 0 on the WPA3 VAPs through eight SAE joins; no oops |
| `rmmod` | pass | rc 0, no oops, BSSs up; a WPA3 attempt then fails and the WPA3 VAP counts 10 unsupported-algorithm frames: the stock words are back without a reboot |
| reboot | pass | the AP loads what it loaded before, joins, the controller reads Stock |

**From the boot hook, 2026-12-29.** With this release and driver in the `SAE` list of `manifest.env`, `hook.sh` loaded the module
with `sae=1` at the AP's start and the WPA3 WLAN came up on both radios by itself. Clients with an AIC8800D80 (5 GHz) and an
AIC8800DC (2.4 GHz) joined with SAE and management frame protection; a wrong password was refused.

**WPA2 and WPA3 on one BSS, 2026-12-29.** The driver takes both key management bits at once: a VAP with `keymgtalgs` 260
(4, PSK, and 0x100, which the patch advertises as SAE) and `rsncaps` 128 advertises `PSK SAE` and `MFP-capable`. `apmgr`
sets the one or the other, so the controller sets both with `iwpriv` once the VAP is up. SAE, WPA2 and WPA2 with management
frame protection joined on both bands, an SAE and a WPA2 client at the same time.

Not looked at on the device: the beacon of the WPA3 VAP after `rmmod` (the neighbour AP's scan table was empty at
that moment); a WPA3 client other than this Windows one; the scorpion and 11ac-wasp builds (same rule, other `ni`
register, emulation only).

The module name is `wlanpatch` whichever build it is, so only one can be loaded: unload the one in place first.

## 9. ZoneDirector 9.12.3.0.166 (zf7762 image): WPA3 clients join on a ZF7962

The `wlan.ko` and `apmgr` of the 9.12.3 `zf7762` image are the files of its `zf7363` and `zf7343` images
(SHA-256 `ad4392d0ab5b`; R600's is another file, where nothing is written). That ZoneDirector's firmware list has no
ZF7962 entry. The module's `sae` rule set has a second receive rule and a second parse rule for it; the rodata rule is
the same. A receive rule and a parse rule are paired by release: unless exactly one receive site, the selector table
and exactly one parse site are found, and the two are of one release, nothing is written.

**Stage a.** In `ieee80211_input` the algorithm is in `v1` (not `s3`), the node in `s3`, the vap in `s2`, the skb in
`s4`. Algorithms 0 (sequence 1), 2 and 0x80 go through the vap's `recv_mgmt` to the forward label at `.text+0x36c8`
(`v0` = `lhu 0x42(s3)`, then `net80211_tac_xmit_to_ac_stamgr(s2, s4, a2)`); everything else is counted at `vap+0x387c`
and freed. Offsets are within `.text.ieee80211_input`:

| order | `.text` | file | stock | patched | |
|---|---|---|---|---|---|
| 1 | 0x383c | 0x16fe0 | `14600040` | `00000000` | `nop` |
| 2 | 0x3834 | 0x16fd8 | `10400011` | `96620042` | `lhu v0,0x42(s3)` |
| 3 | 0x382c | 0x16fd0 | `8e023810` | `24020003` | `li v0,3` |
| 4 | 0x3830 | 0x16fd4 | `7c420580` | `14620012` | `bne v1,v0,0x387c` |
| 5 | 0x3838 | 0x16fdc | `00000000` | `1000ffa3` | `b 0x36c8` |

The order matters because the receive path runs between two writes: after each of them no branch stands in a delay
slot and every frame ends at the hand-up call or at count-and-drop; SAE is handed up only after the fifth. `rmmod`
goes back in reverse. The one side effect of a part-written window is the debug line of a dropped frame.

**Stage b.** `setup_rsn_ie` is inlined into `ieee80211_add_wpa`; key management is `bss+0xd4`, and bit 0x100 copies
`00 0F AC 06` from `.rodata+0x37b8` (file 0x57138). Word 6: `000fac06` -> `000fac08`. The group management suite is
another word and stays `:06`.

**Stage c.** Word 7, `.text.ieee80211_parse_rsn+0x3c0` (file 0xab8c): `3c0306ac` -> `3c0308ac` (`lui v1,0x8ac`).
`:08` then maps to bit 0x100 (index 6). `:06` maps like any suite the driver does not know, so a client offering only
PSK-SHA256 is refused (status 13) by a WLAN that allows bit 0x100 or plain PSK. `:01` and `:02` are unchanged.

**Stages d, e.** IGTK install and the protection tests do not read the key management. `apmgr` sets bit 0x100 for AKM
PSK (0x08) when the VAP's PMF byte is 2, as on 10.1.2; on 9.12.3 that byte is at VAP element offset 97 (from
ControllerTesting's 9.x layout, not re-read here). As on 10.1.2, a patched AP's bit 0x100 means SAE only.

**The module on this release** (read, not loaded): vermagic and `struct module` (0x130, init 0xbc, exit 0x120) are the
ones `wlan_fils.c` supplies, and the 9.12.3 kernel has `printk`, `jiffies`, `param_set_ulong` and `param_get_ulong`.
It has no `nf_register_hooks`, which is a weak import, so `mesh-gari` does not start. The `mcs-htcap` signatures
match this driver too (file 0x23b50 and 0x23dc4), so loading the module applies that fix with or without `sae=1`;
that fix has not been looked at on 9.12.3.

**Tests.** A fixture cut from that driver with `extract.py` runs in the three emulation tests (kept out of the repository: it is
the vendor's code; without fixtures those tests are skipped). `test_sae_module.py`
compiles the module's own `sae_apply()` and `sae_revert()` for the host and runs them over made-up images, and over
the vendor drivers named in `SAE_DRIVERS`: seven words written on 9.12.3 and on the three 10.1.2 builds with the
driver otherwise unchanged, stock again byte for byte after the revert, nothing written on 10.3.1, 10.5.1 and the
9.12.3 R600.

**Device run, 2026-12-28: ZF7962, 9.12.3.0.166.** The module was built with the MIPS compiler (md5 e47fdc46888d) and
loaded by hand from tmpfs with `sae=1`, after `rmmod` of the published one. It ran for 2 h 29 min.

| step | result | what was seen |
|---|---|---|
| load | pass | `sae matched=3 written=7 already=0 failed=0`, the other rules `matched=2 written=3`; free memory the same before and after |
| ten minutes with the existing WPA2 and open networks | pass | no oops, networks up |
| controller adds the WPA3 networks | pass | on the air on both bands |
| WPA3 client, Windows 11, 5 GHz | pass | joined in 2.7 s, ping 14/14; again later in 4.1 s |
| the same, 2.4 GHz | pass | joined in 5.5 s, ping 9/12 |
| WPA3 client, wpa_supplicant 2.10, 5 GHz | pass | SAE group 19, frame protection on, BIP; off the air for 30 s, then joined again after a new SAE |
| WPA2 and open on the patched AP, both bands | pass | joined in 1.5 to 7.8 s |
| WPA2 client that offers frame protection | pass | the WPA2 network does not offer it; joined without |
| free memory | pass | 11.4 MB of 61 MB at the lowest reading, with clients |
| `rmmod` | pass | rc 0, no oops |
| restart | pass | the published module loads, the controller leaves the WPA3 networks out |

A client that returns with its kept key (no new SAE) failed until the controller named the key in message 1. That was the
controller's fault, the same on an H510 with 10.5.1, not the module's.

**The packaged files, 2026-12-28, same AP.** Module sha256 62e966d7cc2e..., installed by the controller and loaded by the
boot hook, which passed `sae=1` by itself.

| step | result | what was seen |
|---|---|---|
| start, twice | pass | `sae matched=3 written=7 failed=0` and `matched=2 written=3`; confirmed after 90 s; no oops; about 17 MB of 61 MB free after the start |
| the controller forgets the AP and adopts it again | pass | module loaded with `sae=1`, networks on the air 38 s after the AP was online |
| Windows 11, 2.4 GHz | pass | joined in 1.5 s, ping 14/14; loss on one spot 0 of 80 with WPA3, 1 of 80 with WPA2 |
| Windows 11, 5 GHz, channel 149 | pass | joined in 7.1 s, ping 14/14 |
| Windows 11 after a restart of the AP, 2.4 GHz | pass | joined in 1.6 s, ping 14/14 |
| the same, 5 GHz, now on channel 60 | pass at the second run | first run: Windows did not find the network ("The specific network is not available"), nothing reached the AP; clients may only listen on a radar channel. Second run: joined in 6.5 s, ping 6/6 |
| wpa_supplicant, 5 GHz | pass | off the air for 53 s, back with a new SAE; sent away by the controller, back in 6 s with its kept key; key forgotten while the AP still listed it, back in 1 s |
| SmartZone 2.6.0.0.388 on the same AP | pass | the hook loads the module without `sae=1`, 3 words written, confirmed; two restarts of 2.6 itself are not counted as tries |

A client that asks for a new association with its kept key while the AP still lists it needs a second try after 11 s. It is
the client (the radio of an R560): it does the same with WPA2, and against an R510 on SmartZone 5.2.2.

Not looked at: roaming between two patched APs; a run longer than 2.5 hours; other 9.12.3 models; a client that vanishes
without signing off (both clients sign off when their interface goes down).

One thing the stricter tests showed about 10.1.2's write order: with four of its five words in place a dropped
Authentication frame leaves the `vap+0x1cc` counter at 2 instead of one higher. The frame is still dropped.

## 10. 802.11r for WPA3 (`ft-sae`), 2026-12-31

After the seven words the module adds FT/SAE (`00-0F-AC:09`) at key management bit **0x800**, the bit 10.5.1's driver has
for it. The drivers keep all 16 bits of `keymgtalgs` and use none above 0x100. No free words are left in either place, so the
drivers call two short routines of the module. Without bit 0x800 on a BSS both do what the words they replace did.

| `keymgtalgs` | the beacon has | |
|---|---|---|
| 0x100, 0x104, 0x114 | SAE; PSK, SAE; PSK, FT/PSK, SAE | as before |
| 0x900 | SAE, FT/SAE | WPA3 with 802.11r |
| 0x914 | PSK, FT/PSK, SAE, FT/SAE | WPA2/WPA3 with 802.11r |

`iwpriv <if> ft_mdid N`, `ft 1` and `keymgtalgs 2304` set it on a BSS that is up.

**The element.** `ieee80211_setup_rsn_ie` (10.1.2), `ieee80211_add_wpa` (9.12.3): the block of bit 0x100 calls the module in
place of `memcpy()`; with 0x800 the routine adds the second selector and counts it. 2 words on 10.1.2, 4 on 9.12.3.

**The association.** `ieee80211_parse_rsn`: the comparisons with `:05`, `:08` and `:04` go through the module, 6 words on both. `:09` is
bit 0x800 where the BSS has it, else unknown (status 13), as before. The driver keeps the client's key management as an index and
refuses a request with a mobility domain with status 43 unless that is 3 or 4 (FT/802.1X, FT/PSK; 10.1.2 `ieee80211_recv_mgmt`
0x55d4-0x55f4, 9.12.3 0x5328-0x533c) [F]. So `:09` gets index 4. Mapping it to SAE's bit, index 6, would be refused.

**The keys.** Nothing to change: the only other reader of that index asks whether it is 0 (10.1.2 0x9070, 9.12.3 0x5b38) [F].

**Loading.** The AP puts a module of this size in KSEG0 and `wlan` in KSEG2, so one `jal` does not reach; the address takes two words. All words
are written, and put back at `rmmod`, with interrupts off: these kernels run one CPU and are not preemptible (vermagic). Both places or
neither; without them WPA3 stays as it was. The log has a line of its own after the `sae` one, which has not changed:

    wlanpatch: ft-sae matched=2 written=8 already=0 failed=0        (written=10 on 9.12.3)

A controller must see this line before it sets 0x800. An older module ignores the bit: the beacon has SAE alone, and a message 3
that also names FT/SAE does not match it.

**Tests.** `test_sae_ft.py` assembles the routines from `wlanpatch.c` and runs them inside the drivers' own code (10.1.2
scorpion, wasp, 11ac-wasp and 9.12.3). Without the bit: the same element for all 64 combinations of the other bits, and the same answer,
stored fields and registers from the parser for 23 suites and 81 pairs. With it: the table above, `:09` with index 4, `:08` with 6.
`test_sae_module.py` runs the writing and putting back over the drivers.

**On the ZF7372** (10.1.2.0.318), module sha256 7d380f1d9356..., loaded by hand from tmpfs, about 7 minutes:

| step | result | what was seen |
|---|---|---|
| load | pass | `sae ... written=7`, `ft-sae matched=2 written=8 failed=0`, no oops |
| networks without FT/SAE | pass | WPA3 on both bands, WPA2, WPA2 with 802.11r, WPA2/WPA3 with 802.11r (FT/PSK, SAE): joined, no ping lost; their beacons as before |
| 0x900, `ft 1` and a domain on the WPA3 BSSs | pass | a client's scan: `SAE FT/SAE` |
| a client asks for FT/SAE | the driver takes it | SAE completed, then the association request reached the controller, which refused it (43): it had no 802.11r for WPA3 on this release |
| `rmmod` | pass | rc 0, no oops; the boot hook then loaded the stored module by itself, and WPA3 clients joined on both bands |

The module of v0.1.20 (sha256 deb4103d8fc0...), loaded by the hook on the same AP, with the controller's side in place, on a WPA2/WPA3 network
with 802.11r: a client joined with FT/SAE on 5 GHz and moved to 2.4 GHz and back in 0.33 and 0.36 s, and WPA2 and SAE clients joined. No oops.
On a ZF7962 with 9.12.3.0.166 it loads and writes its words (`sae` 7, `ft-sae` 10); no FT/SAE client was tried there.

Not tried: the scorpion and 11ac-wasp drivers on an AP. After `rmmod` a BSS keeps its last beacon until something changes it.

The source has changed since in one place: `rmmod` does nothing here when no word was written. That build (sha256 c55e3e5addc3...) was
loaded on the same AP with 0x900 set for some minutes and unloaded, without an oops; no client was tried on it.

## 11. 802.11r for WPA3 on 10.3.1 (PowerPC, R700), 2026-12-31

10.3.1's driver has SAE of its own, at key management bit 0x400, and no FT/SAE: `ieee80211_setup_rsn_ie` has no bit for `00-0F-AC:09`, and
`ieee80211_parse_rsn` takes it for an unknown suite [F]. The `ft-sae` rules of `src/ppc/wlanpatch.c` give it the place of Suite B
with 192 bits (`:0C`), key management bit **0x20000**, which neither the AP's `apmgr` nor the controller sets. Three words, all or none:

| place | stock | patched | |
|---|---|---|---|
| `ieee80211_parse_rsn` | `lis r9,0x0cac` | `lis r9,0x09ac` | the suite looked for is `:09` |
| `ieee80211_parse_rsn` | `li r0,12` | `li r0,4` | its index is FT/PSK's: a request with a mobility domain is refused (43) unless it is 3 or 4 |
| the table of suites | `:0C` | `:09` | the beacon |

`keymgtalgs` 132096 (0x20400) is WPA3 with 802.11r, 132116 (0x20414) WPA2/WPA3; with `ft_mdid N` and `ft 1` before it. The beacon then has
`SAE FT/SAE` and `PSK FT/PSK SAE FT/SAE`, the order in which message 3 must have them. The slot of `:06` (bit 0x100) was tried first:
its suite comes before SAE, which does not match message 3.

The log has a line of its own, and none for `sae`:

    wlanpatch: ft-sae matched=3 written=3 already=0 failed=0

The module's rules for 3.6.2 find no place in 10.3.1's driver, and the three rules none in 3.6.2's (`test_ft_sae_ppc.py`, with `SAE_DRIVERS_PPC`).

**On the R700** (10.3.1.0.45), module sha256 ad190a5ed271..., loaded by hand from tmpfs, 02:00-02:02 UTC: a client moved between the bands
6 of 6 times on WPA3 (FT/SAE), 6 of 6 on WPA2/WPA3 with SAE (FT/SAE) and 6 of 6 with a WPA2 password (FT/PSK), in 0.32-0.42 s, 5 of 5 pings
answered after each. `rmmod` put the words back, no oops. Without the patch no client joined either network while the controller
offered FT/SAE in message 3; on WPA2/WPA3 the client left with reason 17.

**From the start hook**, installed by the controller, same AP and module: loaded 02:44:32 UTC after a restart, the three words written, confirmed 02:46:03;
free memory 147716 kB, 144552 kB before the module was ever there. 18 moves at 03:05-03:07 with traffic to the client: 6 of 6 FT/SAE on WPA3, 6 of 6
FT/SAE on WPA2/WPA3, and 5 of 6 FT/PSK there; the sixth was a new sign-in of 1.28 s. After one FT/SAE move no ping of five was answered.
The new sign-in: the client sent no 802.11r request. The loss: only with traffic from the client alone, in about one of four moves to 2.4 GHz, and the AP
then counts one unencrypted frame of the client and nothing else (ControllerTesting, docs/firmware/lwapp-11r.md); not captured over the air.

Not tried: other builds of 10.3.1; roaming between two patched APs.

## 12. Unleashed 200.7.10.202.145 (MIPS, R600): WPA3 and 802.11r (`ft-sae`)

Unleashed `200.7.10.202.145` (`wlan.ko` SHA-256 `5090cb8b0ab0`) carries the same `sae-recv` (`ni = s2`) and `sae-rodata`
sites as 10.1.2 scorpion, and a `ieee80211_parse_rsn` with FILS suites (`:11`, `:10`, `:0f`, `:0e`) around `:06`
(`sae-parse-2007`). In that binary search `00-0F-AC:08` falls between pivots `0x05ac0f01` and `0x0fac0f01`, landing
straight on the `t9` (`:06` -> bit `0x100`) compare; repointing `lui v0,0x6ac` -> `lui v0,0x8ac` maps `:08` to index 6.

For 802.11r (`ft-sae`), `200.7` needs no trampoline code: three plain-word edits repurpose the unused FILS-SHA256 slot
(bit **`0x400`**, `00-0F-AC:0E`, emitted right after bit `0x100` in `ieee80211_setup_rsn_ie`) to FT/SAE (`00-0F-AC:09`)
with index 4 (FT/PSK, accepted by the mobility-domain check in `ieee80211_recv_mgmt`):

| site | stock | patched | |
|---|---|---|---|
| `.rodata` selector (`:0e`) | `000fac0e` | `000fac09` | bit `0x400` advertises FT/SAE in the beacon |
| `ieee80211_parse_rsn` compare | `3c020eac` | `3c0209ac` | recognises incoming `:09` |
| `ieee80211_parse_rsn` index | `2402000e` | `24020004` | stores index 4 instead of 14 |

All three `ft-sae` words are applied or reverted together after `sae_apply()`, logging:

    wlanpatch: ft-sae matched=3 written=3 already=0 failed=0

Verified in Unicorn emulation (`test_sae_passthrough.py`, `test_sae_rsn.py`, `test_sae_ft.py`) and host-compiled
`sae_apply()`/`sae_revert()` (`test_sae_module.py`). Pending live R600 hardware verification.
