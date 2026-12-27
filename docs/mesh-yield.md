# mesh-yield: two mesh APs cabled to each other both lose their uplink

**Not proven on APs yet.** The rule is tested on made-up frames only.

## Symptom

Two mesh APs are cabled to each other, and neither has another wired way to the
network. After their parent went away (it changed channel, say), both can stay
offline for many minutes, although each reaches a parent over the air. Seen with
an H500 on 3.6.2 and an R500 on 5.2.2: 71 minutes, with short links in between.

The 3.6 AP's `meshd` gets its uplink and gives it up 5 to 8 seconds later:

```
stat: W -> M [4: CONNECT_SUCCESS]
stat: M -> I [18: FOUND_MAP_MAP_ON_ETH]
```

## Cause

Every mesh beacon (EtherType `0x88bc`) also carries the sender's best wireless
candidate and that candidate's score. `meshd` in 3.6.2 compares it with its own
uplink, and drops the uplink when the wired neighbour's candidate is clearly
better. It does not ask whether the neighbour has an uplink. When it has none, or
only the one through this very AP, both APs are without one from that moment.
The neighbour's own attempt can fail (`Association request to the driver
failed` on the R500), and then it starts again.

## Fix

`src/common/mesh_yield.h` uses the hooks of [mesh-gari](mesh-gari.md). In a beacon
that comes in on an Ethernet port it sets the candidate's score to 0, which `meshd`
reads as the lowest one, but only while

- this AP's own beacons, at most 5 seconds old, say that it has a wireless uplink
  (state `M`, associated), and
- the neighbour has no uplink (state `I`), or is cabled behind this AP (state `K`,
  with this AP on the path in its beacon).

Only this AP's own copy of the beacon changes. The firmware keeps these beacons on
a bridge of their own with the Ethernet ports (`brm1`, seen on an H500 with 3.6.2),
so an AP with two cables can pass one on to another AP, and that one gets it as it
was sent. On MIPS and PowerPC the change is made in the bridge's local-in hook, on a
private copy. The ARM hooks sit before and behind the bridge, so there the score is
put back, on a private copy too, when the beacon leaves on another port.

The neighbour then takes the cable. Everything else stays as the firmware does
it, because giving up the uplink is what prevents a loop when both APs have
a way to the network. That covers a neighbour that

- is a root, or is marked as one;
- has a wireless uplink, is connecting (`W`), or is about to (`C`);
- is cabled behind another AP;
- is starting, or sends a beacon in another layout.

One of the two APs needs the fix: the one on 3.6 that holds the uplink. It is
active where mesh-gari is. A neighbour with a better candidate may still move to
the air later through state `C`; the handover then goes as it does without the
fix.

| Field | Offset from the MAC header |
|---|---|
| flags, low byte: 0x02 associated, 0x04 root, 0x08 uplink, 0x10 priority | 0x21 |
| state | 0x22 |
| path from the root to the sender: 2, length, addresses | 0x2de |
| candidate's address and score | 0x3c8, 0x3ce |

The offsets are the same in beacons captured from the H500 (3.6.2) and the R500
(5.2.2).

## Tested

`tests/mesh-gari/run.sh` runs the rule in every module under qemu. On APs: not yet.
