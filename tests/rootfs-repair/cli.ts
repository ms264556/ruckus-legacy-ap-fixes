// SPDX-License-Identifier: MIT
//
// cli.ts - the rootfs-repair command line on top of rootfs-repair.ts, so that
// test.py runs every test through the TypeScript wrapper and the wasm module.
//
//   node cli.ts WASM info IMAGE
//   node cli.ts WASM repair STOCK OUT [PATH OFFSET OLDHEX NEWHEX]
//   node cli.ts WASM verify STOCK OUT [PATH OFFSET OLDHEX NEWHEX]
import { readFileSync, writeFileSync, statSync, existsSync } from "node:fs";
import { RootfsRepair } from "../../src/rootfs-repair/rootfs-repair.ts";
import type { Correction, Result } from "../../src/rootfs-repair/rootfs-repair.ts";

const [wasm, cmd, a, b, ...rest] = process.argv.slice(2);
const rr = await RootfsRepair.load(readFileSync(wasm));
// The values go through unchecked: refusing a bad correction is the tool's job.
const corr: Correction | undefined = rest.length
    ? { path: rest[0], offset: rest[1] as unknown as number, old: rest[2] ?? "", new: rest[3] ?? "" }
    : undefined;

let r: Result;
if (cmd === "info" && a) {
    r = rr.info(readFileSync(a));
} else if (cmd === "repair" && a && b) {
    for (const o of [b, b + ".part"]) {
        if (existsSync(o) && statSync(a).ino === statSync(o).ino && statSync(a).dev === statSync(o).dev) {
            console.log("error: output " + o + " is the input image");
            process.exit(2);
        }
    }
    r = rr.repair(readFileSync(a), corr);
    if (r.image)
        writeFileSync(b, r.image);
} else if (cmd === "verify" && a && b) {
    r = rr.verify(readFileSync(a), readFileSync(b), corr);
} else {
    console.log("usage: cli.ts WASM info|repair|verify ...");
    process.exit(2);
}
process.stdout.write(r.log);
process.exit(r.exitCode);
