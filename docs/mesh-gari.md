# mesh-gari: an eMesh AP behind a 3.6 mesh AP keeps dropping its uplink

## Symptom

A 5.x AP cabled to a mesh AP that runs 3.6 changes between eMesh (`K`) and
island (`I`) every 1-2 seconds, in bursts: about 28 seconds of flapping, then
about 41 seconds of quiet, over and over. Its `meshd` logs `K -> I [GW_DETECTED]` and
`I -> K [PROPOSE_UPLINK]`, and each round raises event 407
(`emapUlinkConnectWithMap`).

## Cause

An eMesh AP ARP-pings the gateway to learn whether the gateway is on its own
wire. The reply also reaches it through its parent, so the parent has to mark
it. `rks_mesh_gari.ko` ("mesh GW arping role identification"), in 5.1 and later,
does both halves:

- **parent**: an ARP reply received on the mesh uplink (`wlan63` or `wlan31`)
  for a wired mesh neighbour gets the parent's own mesh address as its Ethernet
  source;
- **child**: a gateway reply whose Ethernet source is a mesh neighbour is not
  counted as a gateway on the wire.

3.6 has neither half. The child behind it sees the gateway's own MAC address and
takes the gateway as directly wired. A burst starts 40 s after the first such
reply, and no more come once the replies are marked.

## Fix

`src/common/mesh_gari.h` is the parent's half. It does three things in the
bridge of the 3.6 AP:

1. takes the AP's own mesh address from the mesh beacons (EtherType `0x88bc`) it
   sends;
2. lists the wired mesh neighbours from the beacons received on the Ethernet
   ports;
3. marks ARP replies from `wlan63`/`wlan31` to a listed neighbour.

How it gets at the frames depends on the kernel:

| Module | Hooks |
|---|---|
| MIPS, PowerPC (2.6.32) | bridge netfilter: LOCAL_OUT, PRE_ROUTING and FORWARD, one for each step |
| ARM (3.14, 4.4) | two function pointers of the Ruckus bridge: `br_l2uf_handler_hook` for every frame in, `calea_mirror_downlink_hook` for every frame out |

The ARM bridge does not call those netfilter hooks: they register without an
error and never run. Its output hook is not told where a frame came from, so the
input hook notes a reply from the mesh, and the output hook marks the one noted.
Handlers the firmware already has on either pointer are still called.

It stays out when:

- the firmware has `rks_mesh_gari_handler` (5.1 and later);
- the kernel has no bridge netfilter (2.6). The imports are weak, so the module
  still loads there for its other fixes;
- the kernel's own code shows none of the `sk_buff` layouts below.

There are no kernel headers to build against, so each module lists the layouts of
its 3.6 kernels, each with the instructions that read those fields in the
kernel's own `skb_make_writable()`, `br_handle_frame()` and, on ARM,
`br_dev_queue_push_xmit()`:

| Module | 3.6 models | `len` | `data` | MAC header |
|---|---|---|---|---|
| `wlanpatch-mips.ko` | C500, H500, R300, ZF7055, ZF7352, ZF7372 | 0xa4 | 0x108 | pointer at 0xec |
| `wlanpatch-ppc.ko` | R700, ZF7781CM, ZF7782, ZF7982 | 0xa4 | 0x108 | pointer at 0xec |
| `wlanpatch-arm.ko` | C110, E510, H320, H510, R510, T310 | 0xa4 | 0x10c | offset at 0xf0 |
| `wlanpatch-arm.ko` | R610, R710, R720, T610, T710, T811CM | 0xa8 | 0x110 | offset at 0xf4 |
| `wlanpatch-arm44.ko` | R730 | 0xb4 | 0x110 | offset at 0xf6 |

`rmmod wlanpatch` removes the hooks. The child keeps its "marked" flag after
that, so the flapping may not return until the child clears it.

## Tested

Each 3.6.2 parent was a mesh AP behind an R650 on 7.2, with an R500 on 5.2.2
cabled to it. The module was loaded on the parent during or just after a burst,
and the next four or more bursts never came.

| Module | Parent | Result |
|---|---|---|
| `wlanpatch-mips.ko` | H500 | no flap in 5 minutes |
| `wlanpatch-arm.ko` | H510 | no flap in 5 minutes |
| `wlanpatch-ppc.ko` | R700 | no flap in 5 minutes, with a build from before the hooks moved to their present form; the present one is tested only under qemu |
| `wlanpatch-arm44.ko` | R730 | **the fix is not proven**: the module loads, starts its hooks and unloads, but the R730's own mesh link to the R650 did not work reliably even without the module, so it was never loaded there as a mesh parent |

The second ARM layout (R610 and similar) matches the R610's kernel, but has not
run on an AP. A power mode that turns off the R730's 1 Gbps port, such as
802.3at, leaves only its PoE port for a child.

On ZoneDirector 10.1.2.0.318 (ZF7372) the module loads, the hooks start, and a
client passes traffic (127/66 Mbit/s). Whether they stop the bursts
there is **not shown**: no mesh child with a cabled device was available.

`tests/mesh-gari/run.sh` runs every module's hooks on made-up frames under qemu.
