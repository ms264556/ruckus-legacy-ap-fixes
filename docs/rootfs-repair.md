# rootfs-repair: correct one file inside a firmware image

## Why

Every other fix here is applied at runtime by a start script in
`/writable/data/scripts/start/`. On the 200.19-era images that script runs
*after* `rsmd` has loaded the Wi-Fi driver and started the radios, so a bug that
happens while the radios start cannot be fixed that way: the corrected driver
has to be in the installed image already.

The case this was written for is an R730 running the R850 build, where a radio
numbering error in `wifi_3_0.ko` fails a start-up check and both radios stay
down ([background](https://github.com/ms264556/Hackery/discussions/13)).

`rootfs-repair-arm` runs on the AP. It takes a stock image you supply, applies
one byte correction to one file in its root filesystem, and writes a new image.
A second command proves that nothing else changed. No firmware is distributed
here.

## How it works

The AP has no `xz`, `mksquashfs` or `unsquashfs`, and little room, so nothing is
unpacked and the root filesystem is not rebuilt.

| Step | Detail |
|---|---|
| Reads the image | 160-byte `RCKS` header, kernel padded to a 64 KiB boundary, squashfs root filesystem, optional trailer. The header checksum and payload MD5 must both be correct or the image is refused. |
| Finds the file | Walks the squashfs directory and inode tables to the file, then to the one 256 KiB data block that holds the bytes. |
| Applies the correction | Decodes that block. Refuses unless it decodes to the length the file size says and the bytes at the offset equal the stated current bytes. |
| Encodes the block again | To exactly the length of the stock block, so no other byte of the root filesystem moves. |
| Writes the image | The stock image with that block replaced, the payload MD5 and header checksum redone, `image_type = 0`, `tail_offset = 0` and no trailer. |

So the output differs from stock in the bytes of one compressed block (two, if
the correction crosses a block boundary) and in those header fields, and nowhere
else. Every other file, the directory and inode tables, and the stock xz options
record are the stock bytes. mksquashfs stores identical files once, so the tool
reads every inode and refuses if another file uses the same block.

The block is encoded with the stock encoder's settings first (xz preset 9
extreme, `lc0 lp2 pb2`, CRC32), then with neighbouring `lc/lp/pb` and match
length settings, then with no integrity check, until the result is no longer than
the stock block. The ARM-Thumb branch filter is used only if the stock block uses
it. The few spare bytes go into the xz block header's own padding (up to about
1 KB). If the first try is more than 4 KB short, or no setting lands within the
padding range, the end of the block is stored uncompressed, as much of it as makes the length exact. If
nothing fits, the tool refuses and writes nothing.

Two runs on the same input give byte-identical output.

### Measured on `R850_200.19.7.112.291.bl7`

| | value |
|---|---|
| `next_image` (root filesystem offset) | `0x430000` |
| `image_type` | 2, with a 3165-byte trailer |
| header checksum | RFC 1071 over the 160 header bytes with the field zeroed |
| payload MD5 | over `[160, 160 + binl7_len)`: kernel, padding and root filesystem, not the trailer |
| root filesystem | squashfs 4.0, xz, 256 KiB blocks, 12,095 inodes |
| `lib/modules/4.4.60/net/wifi_3_0.ko` | 1,553,896 bytes in six data blocks, none with the branch filter |
| a 4-byte change in each of the six blocks | fits the stock block length (tries per block in the test log) |

## The correction

Four values, given on the command line. Nothing about them is built into the
tool.

| Value | Meaning |
|---|---|
| `PATH` | file inside the root filesystem |
| `OFFSET` | byte offset in that file |
| `OLDHEX` | bytes there now; the tool refuses if they differ |
| `NEWHEX` | bytes to write, same length |

This repository does not yet hold the real correction for the R730 case.

Not supported, and refused: a file smaller than one block (it lives in a shared
fragment block), a file with hard links, a file whose block another identical
file shares, a sparse block, a correction spanning
more than two blocks, an image that is not squashfs 4.0 with xz.

## Use, on the AP

Copy `rootfs-repair-arm` and the stock `.bl7` to the AP. The stock image and the
output are each about 71 MB; both must fit where you put them.

```sh
# 1. Check the stock image
./rootfs-repair-arm info R850.bl7

# 2. Build the repaired image (PATH OFFSET OLDHEX NEWHEX)
./rootfs-repair-arm repair R850.bl7 R850-repaired.bl7 \
    lib/modules/4.4.60/net/wifi_3_0.ko 1234 aabbccdd aabbccde

# 3. Prove it
./rootfs-repair-arm verify R850.bl7 R850-repaired.bl7 \
    lib/modules/4.4.60/net/wifi_3_0.ko 1234 aabbccdd aabbccde
```

The values in the example only show the form.

`verify` compares the two images byte for byte. It passes only when:

- the header checksum and payload MD5 of the repaired image recompute, its
  `image_type` and `tail_offset` are 0, and nothing follows the payload;
- every other header byte equals stock;
- every payload byte equals stock, except inside the block that holds the
  correction;
- that block, decoded, differs from the stock block only at the correction's
  offset, from `OLDHEX` to `NEWHEX`.

It prints the file and the changed bytes. Without a correction, `repair` only
redoes the header and `verify` requires the payload to equal stock. A failed
check exits with status 1; a refused input exits with status 2.

## From TypeScript

`rootfs-repair.wasm` is the same C code built for WebAssembly, and
`rootfs-repair.ts` runs it in Node or a browser with no dependencies. The images
it writes are byte-identical to the ARM tool's. Each call runs a fresh instance
with the images held in memory; it reads and writes no host files.

```ts
import { RootfsRepair } from "./rootfs-repair.ts";

const rr = await RootfsRepair.load(wasmBytes);            // bytes of rootfs-repair.wasm
const correction = { path: "lib/modules/4.4.60/net/wifi_3_0.ko", offset: 1234, old: "aabbccdd", new: "aabbccde" };
const fixed = rr.repair(stock, correction);               // stock: Uint8Array of the .bl7
if (!fixed.ok) throw new Error(fixed.log);
const proof = rr.verify(stock, fixed.image!, correction); // proof.ok, proof.log
```

`info`, `repair` and `verify` return `{ ok, exitCode, log, image? }` with the
same exit codes and text as the command line. The file uses only erasable type
syntax, so Node 22.6 or later runs it without a build step.

## Install

The output is an unsigned image, installed through the AP's own firmware
upgrade (`Maintenance` > `Upgrade`, local file, in the AP's web interface, or
its `fw` commands).

Which image types a running firmware accepts is described in the
[`ruckus_ap_firmware_mod` README](https://github.com/ms264556/ruckus_ap_firmware_mod#ruckus-ap-firmware-notes):
a firmware that was itself installed as a signed image accepts only signed
images, so the AP must first be on a release from which an unsigned image can be
installed. Follow that README for your model.

Installing the stock image again restores the stock driver.

## Not verified

- **On an AP.** The ARM binary has only run under `qemu-arm`. No image built by
  it has been installed on hardware, so that the radios of an R730 come up with
  the corrected driver is untested, as is the run time on the AP's CPU.
- **Kernel 4.4.60.** The re-encoded block is read back by liblzma and by
  xz-embedded, the xz decoder the Linux kernel uses, but not by that kernel
  itself.
- **Other models.** Tested on the R850 200.19.7.112.291 image only.

## Tests

`tests/rootfs-repair/run.sh` builds a small image and checks the null round
trip, 4-byte corrections, the guards and the verifier with the ARM binary under
`qemu-arm`; `run.sh wasm` runs the same checks through `rootfs-repair.ts`. 
The null repair, the first and middle corrections and the stored-block
correction are also unpacked with `unsquashfs` and compared entry by entry
against stock by `hostcheck.py`, which shares no code with the tool. Damaged
images (offsets that wrap, block lengths that do not match the file, a block
shared by two files) must each be refused.
With `STOCK_BL7=/path/to/stock.bl7` the same checks run on that image.
