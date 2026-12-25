# mesh-vlan-rx: tagged frames from the mesh lose their EtherType

MIPS only. The ARM drivers do not have this bug and are not changed; see
[ARM](#arm-31443-no-rule).

## Credit

The bug and its fix were found by Dan Brown in
[`dbro/zd1200`](https://github.com/dbro/zd1200), which patches `wlan.ko` in the
AP firmware image (catalog rule `ap_11n_scorpion_mesh_vlan_rx`). This repository
applies the same change at runtime instead of rebuilding the firmware. That
project reports the symptom on an R600 under ZoneDirector 10.5.1.0.276 and
later: the mesh AP shows as connected but passes no traffic, ARP stays
unresolved, and older releases are not affected.

## Background: the two padding bytes

The 5 GHz offload radio hands frames to `ieee80211_input()` already in Ethernet
form, behind a 64-byte receive header and marked with bit `0x400` in the
`sk_buff` control block. The driver knows that an 802.1Q frame from that radio
can carry two extra bytes between the VLAN tag and the inner EtherType:

```
dst(6) src(6) 81 00 TCI(2) [00 00] type(2) payload
```

Removing them is `memmove(data + 2, data, 16); skb_pull(skb, 2);`. Tagged
frames reach an AP over the air only on a mesh link, which carries the wired
VLANs between APs. The drivers do not show which side adds the bytes or when;
that is radio firmware.

## Cause (MIPS)

The MIPS drivers of ZoneDirector 10.5.1 and SmartZone 5.2.2.0.2132 remove the
two bytes from every `0x8100` frame from the offload radio, without checking
that they are there:

```c
skb_pull(skb, 64);
if (ethertype(skb->data) == 0x8100) {
    memmove(skb->data + 2, skb->data, 16);
    skb_pull(skb, 2);
}
```

A frame that arrives without padding loses its inner EtherType: the frame is
two bytes short and its payload starts where the EtherType should be. The fix
turns the conditional branch guarding the block into an unconditional one, so
the block is always skipped.

## Fix (MIPS, 2.6.32.24)

The check tail ends in a `bnel` that is rewritten to an unconditional `b`:

| | value |
|---|---|
| stock | `0x5462000b` (`bnel`) |
| patched | `0x1000000b` (`b`) |

The 64-byte signature (catalog rule `ap_11n_scorpion_mesh_vlan_rx`) masks the
branch displacement and two relocated HI16/LO16 halves; the exact stock word is
verified before the write. This rewrite changes three bytes of the word, so the
signature no longer matches afterwards — `rmmod` cannot revert it and a reboot
reloads the stock driver.

The same block is in SmartZone 5.2.2.0.2132 (R310, R500, R600 family) with
`skb->data` at `0x114` instead of `0x108`, so two signatures are tried:

| build | `lw` words at +24 and +28 |
|---|---|
| 3.x / ZD | `0x8ea20108`, `0x8ea50108` |
| SZ 5.2.2.0.2132 | `0x8ea20114`, `0x8ea50114` |

5.2.2.0.2122 does not have the block.

With the block skipped a frame that does arrive padded keeps its padding. The
R600 validation in `dbro/zd1200` and the driver's other readers of the same
frames (which take the inner EtherType straight after the tag) say MIPS mesh
frames are not padded; no MIPS frame with padding has been captured here.

## ARM (3.14.43): no rule

The ARM drivers have the later, checked form of the same code. Just before
`ieee80211_deliver_data()`:

```c
if (ethertype(skb->data) == 0x8100 && (vap->flags_ext & 0x40000000)) {
    check_l2uf_hw_padding(skb);            /* padded layer 2 update frame */
    type = be16(skb->data + 0x12);         /* EtherType, if padded */
    if (type == 0x0800 || type == 0x0806 || type == 0x86dd) {
        memmove(skb->data + 2, skb->data, 16);
        skb_pull(skb, 2);
    }
}
```

`0x40000000` is the mesh flag: `iwpriv <vap> mesh 1` (parameter 90) sets it on a
station or AP VAP. The word is at `vap + 0x464` (`0x484` in Unleashed 200.15).
`check_l2uf_hw_padding()` removes the padding when the frame is an 802.3 length
frame whose bytes `0x14..0x16` are `00 00 f5`, the XID of a layer 2 update two
bytes late. So padding is removed only on a mesh VAP and only when the frame
shows it, and an unpadded frame is delivered as received.

Up to v0.1.12 this repository rewrote the `bne` after `cmp r3,#0x8100` to `b`
(rules `mesh-vlan-rx-zd` and `mesh-vlan-rx-sz`) on the assumption that it
guarded the MIPS block. It guards the code above instead, so the rewrite turned
the padding removal off: an unpadded frame was delivered the same as before, and
a padded IPv4, ARP, IPv6 or layer 2 update frame from the mesh kept its two
bytes and was no longer a valid frame. The rules are removed and
`wlanpatch-arm.ko` leaves the driver's code as shipped.

Checked drivers, all with the checked form and none with the MIPS block:

| firmware | image family |
|---|---|
| ZoneDirector 10.5.1.0.282 | ap-arm-dakota (H510, R510 …), ap-arm-qca (R610, R710 …) |
| SmartZone 5.2.2.0.2132 | R510 family, R710 family |
| Unleashed 200.15.6.212.27 | R510 family, R710 family |

Two limits of the vendor's check are visible in the code and are left alone, as
neither has been seen on a device: a padded frame of another inner type (EAPOL,
for one) keeps its padding, and an unpadded frame whose two bytes after the
inner EtherType read `0800`, `0806` or `86dd` (a second VLAN tag for VLAN 2048,
for one) loses two bytes.

## Tests

`tests/mesh-vlan-rx/run.sh` runs the vendor instructions around the site under
Unicorn on crafted frames (untagged and tagged IPv4, ARP, IPv6, EAPOL and layer
2 update, with and without padding, mesh flag set and clear) and compares the
delivered frame with the one sent. It runs the code as shipped, with the rules
of `src/<arch>/wlanpatch.c`, and (ARM) with the old rewrite. `--table` prints
every result. The fixtures hold only the instructions executed, with the SHA-256
of the `wlan.ko` they were cut from; `extract.py` makes one from a driver.

| driver | frame from the mesh | as shipped | old ARM rewrite | this release |
|---|---|---|---|---|
| MIPS, ZD 10.5.1 and SZ 5.2.2.0.2132 | tagged, no padding | 2 bytes lost | – | whole |
| | untagged | whole | – | whole |
| ARM, all six above | tagged, no padding | whole | whole | whole |
| | tagged IPv4/ARP/IPv6/L2 update, padded | whole | padding left in | whole |
| | untagged | whole | whole | whole |

## Checking on devices

Emulation shows what the code does with a frame, not which frames the radios
produce. To confirm on hardware:

1. Two APs of one family as root and mesh AP, 5 GHz mesh link, one family at a
   time: R600 pair on ZoneDirector 10.5.1.0.282 (MIPS); R510 pair and R710 pair
   on ZoneDirector 10.5.1.0.282 and on SmartZone 5.2.2.0.2132 (ARM).
2. Root AP on a trunk port carrying the management VLAN and a tagged client
   VLAN (say 100). A WLAN on VLAN 100, and a wired host on VLAN 100 behind the
   switch. Connect a client to that WLAN on the mesh AP. Also put a host on the
   mesh AP's Ethernet port, on a trunk with VLAN 100.
3. From the client and the mesh-side host: DHCP, `arping` and `ping` the wired
   host (IPv4), `ping6` its link-local address, and `iperf3` both ways. Capture
   on the wired side of each AP (`tcpdump -e -n vlan 100`).
4. Run it three ways: stock (no module), the v0.1.12 module, this module. Read
   `/tmp/wlanpatch.log` and `dmesg | grep wlanpatch` for what was loaded.
5. Expected. MIPS: stock passes no tagged traffic over the mesh (ARP
   unresolved), both modules pass it all. ARM: stock and this module pass it
   all and captures show well-formed frames; v0.1.12 either matches (the radio
   does not pad these frames) or shows tagged frames with `00 00` after the tag
   and failed ARP/IP on VLAN 100 (it does). Either ARM result keeps the rule
   out; the second is the fault this release removes.
