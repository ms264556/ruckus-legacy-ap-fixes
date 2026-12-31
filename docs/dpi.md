# Traffic engine for firmware that has none (rmc_dpi, rmc-dpi)

ZoneDirector 9.12.3 (ZF7962, MIPS, Linux 2.6.32.24) has no `avpd`, and its kernel no netfilter. This pair does what
`avpd` does on later firmware: blocks sites by category, reports usage by application, and puts calls and games first.

| Part | File | Does |
|---|---|---|
| `rmc_dpi.ko` | `src/dpi/rmc_dpi_mod.c`, `rmc_dpi_stub.c` | sees every frame that enters the bridge, holds the ones that ask for a name, counts bytes, marks packets |
| `rmc-traffic-mips` | `src/dpi/rmc-dpi.c`, `rmc-names.c` | reads names, decides, answers blocked clients, writes the report |
| | `src/dpi/rmc-keep.c` | keeps the last list in flash |
| `rmc-urlfilter` | `src/urlfilter/` | says which categories a name has, as on other firmware |

## The module

It takes the place of `br_handle_frame_hook`, which `netif_receive_skb` calls for each frame from a bridge port, and calls
the one that was there. Both are exported by the stock kernel. `insmod` checks ten structure offsets against the kernel's own code
and refuses another kernel.

- **Blocking network.** A DNS question (UDP 53, to any server), TLS ClientHello or HTTP request is held until the program
  answers, 200 ms at most, 32 at a time; then it goes on. A ClientHello of more than one segment is asked about segment by segment. After 8 questions without an answer nothing is held until the
  program reads or writes again. When the program has not read or written for 10 s, every frame passes, also UDP 443. UDP 443 is dropped, so that browsers use TCP, whose name can be read.
- **Counting.** 1024 flows by client, server and server port; the program reads them every 2 s.
- **Marking.** The flows the program classes get their DSCP bits set on the way to the client and back: 0xC0 calls, 0xA0
  games over UDP. The radio driver queues by them. Calls get 0xA0 where a network has a speed limit.

- **Guard.** From a client of a network with `guard`, router advertisements, DHCPv6 answers (UDP 546) and DHCP answers (UDP 68) are dropped.
  This too ends 10 s after the program does.

The program hears of frames on `lo` (EtherType 0x88B6) and answers through `/proc/rmc_dpi`; both are in `rmc-dpi.h`.

## The program

`rmc-dpi -c <config> [-r <report> -x <program> -i <seconds>]`. The configuration is the `[policy]` blocks of `avpd`'s
`web_filter_config.txt`, then `<BSSID> <policy id, 0 for none> [count] [prio|prio-video]` for each network,
and `guard <BSSID>` for each whose clients may not act as a router or DHCP server (earlier versions pass over such a line). SIGHUP reads it again; a network that is gone
from it is turned off in the module.

- A blocked name gets "no such name" for DNS, a reset for TLS and HTTP, over IPv4 and IPv6.
- An address is named after the DNS question that gave it, or the TLS or HTTP name sent to it, for each client. The table of
  applications is `rmc-names.c`; another site counts under its domain, traffic without a name under its address.
- A post-quantum key makes the ClientHello of a browser longer than a segment, with the name before or behind it. The program puts
  up to 3 kB of 16 connections together, and refuses the segment that completes a blocked name.
- The report holds 768 clients' sites. A full one goes out at once; what comes within two minutes of that and does not fit is left out.
- The report has the form `ApStatsDecoder.DecodeAvcReport` reads in the controller.

Not seen: encrypted ClientHello, a ClientHello whose segments arrive out of order. DNS over TCP and TLS (853) is not read; the
connection that follows is still checked by its TLS name.

## After a restart

With `-k <file>` the program keeps the list of `rmc-urlfilter` in the flash and uses it while `rmc-urlfilter` does not run or has no list, so an AP that
restarts without its controller blocks too.

- **Where:** the erase blocks behind the image in each of the two firmware slots, which belong to no file system and no checksum. In the running slot
  the first 512 kB are left to `rmc-radiusd`, whether it is there yet or not; `scripts/build-radiusd.sh` fails when the MIPS one is longer. A ZF7962 with
  9.12.3 and 2.6 has three blocks of 256 kB for the list, a ZF7372 with 9.12.3 and 10.1.2 has 4.4 MB behind the running image.
- **Not:** behind a signed image, one that does not reach into its root file system, or one that other bytes follow in its last block (in a format with signatures also in the next); in partitions that do not lie end to end;
  in a flash of another size than 16 or 32 MB.
- **Upgrades:** the controller stops the program, and a write with it, before it changes the other slot. Before each block the program also looks at
  the images again, and for `fw`, `flashcp`, `flash_erase` or any process that has the flash open for writing.
- **What:** the entries of the filter with as many of their low bits as the room allows, 20 to 32. A name's three entries still XOR to its fingerprint, a shorter one.
  220,000 names get 24 bits there, and 1 of 220,000 other names was taken for a listed one.
- **When:** a list a day newer, an eighth longer, or of other sources, or after `rmc-radiusd` was written over the kept one. Blocks that would not change are left alone. The file with the place and the checksum
  gets the checksum last, so half a list is never used. A write that fails is tried three times, then once a day.

## Measured

ZF7962, 9.12.3.0.166, a client on 5 GHz at 20 MHz, 2026-12-31. Loaded for 2 h 16 min; no kernel error, and none of 418 pings
lost while it was loaded again and removed.

| | With | Without |
|---|---|---|
| TCP to the client, 4 streams | 43.3 and 40.0 Mbit/s | 40.9 and 40.6 Mbit/s |
| TCP from the client | 36.4 and 32.9 Mbit/s | 31.6 and 34.8 Mbit/s |
| Processor, no client | 24 % | 23 % |
| Free memory | 8.2 MB | 8.6 to 8.9 MB |

A blocked name was answered in 1 to 3 ms. A 3.00 MB download was reported as 3.12 MB, headers included. A new call or game was
marked from its fourth packet, sent every 0.1 s, on.

## Build and test

    ./scripts/build-dpi.sh             # mips-linux-gnu-gcc, and a pinned Zig that it downloads
    tests/dpi/run.sh                   # the program with the address sanitizer, the module against a stand-in kernel

A release has them as `rmc_dpi-mips.ko` and `rmc-traffic-mips`. The controller puts them in `/writable/rmc-traffic` with a start
script, or in `/tmp/rmc-traffic` where flash is short, and runs `rmc-traffic.sh` (`TrafficEngineApService`).

Every load is counted in `/writable/rmc-traffic.boots`, and an hour without a restart ends the count. After three in a row the AP does without this
version of the two files, and the controller says so on the AP's page. The controller asks every hour, and the AP begins anew once a day when it has been up for
an hour: a module that crashes it costs three restarts a day at most, and nothing turns blocking off for good. A restart that was ordered, a power cut and a stop by the controller do not count, as in `deploy/hook.sh`. A load that cannot be counted is not made.
