// SPDX-License-Identifier: MIT
//
// rootfs-repair.ts - run rootfs-repair (rootfs-repair.c, built as
// rootfs-repair.wasm) from TypeScript, in Node or a browser, with no
// dependencies. The images it writes are byte-identical to the ARM tool's.
//
//   const rr = await RootfsRepair.load(wasmBytes);
//   const fixed = rr.repair(stock, { path: "lib/modules/4.4.60/net/wifi_3_0.ko",
//                                    offset: 1234, old: "aabbccdd", new: "aabbccde" });
//   if (!fixed.ok) throw new Error(fixed.log);
//   const proof = rr.verify(stock, fixed.image!, correction);   // proof.ok, proof.log
//
// The module is a WASI command. Each call starts a fresh instance with the
// images as files in memory; nothing touches the host's files or network.
// Only erasable type syntax is used, so Node can run this file as it is.

/** One byte correction: the bytes at `offset` in `path` must equal `old` and become `new`. */
export interface Correction {
    /** File inside the root filesystem, e.g. "lib/modules/4.4.60/net/wifi_3_0.ko". */
    path: string;
    /** Byte offset in that file. */
    offset: number;
    /** Bytes there now, as hex or bytes. The repair is refused if they differ. */
    old: string | Uint8Array;
    /** Bytes to write, as hex or bytes, the same length as `old`. */
    new: string | Uint8Array;
}

export interface Result {
    /** True when the tool exited with status 0. */
    ok: boolean;
    /** 0 ok, 1 verification failed, 2 refused or bad input. */
    exitCode: number;
    /** Everything the tool printed. */
    log: string;
    /** The repaired image, from `repair` when it succeeded. */
    image?: Uint8Array;
}

const ESUCCESS = 0, EBADF = 8, EINVAL = 28, ENOENT = 44;
const FILETYPE_CHAR = 2, FILETYPE_DIR = 3, FILETYPE_FILE = 4;
const OFLAG_CREAT = 1, OFLAG_TRUNC = 8;

interface MemFile { data: Uint8Array; size: number; ino: number; }
interface OpenFile { file: MemFile; pos: number; }

class Exit extends Error {
    code: number;
    constructor(code: number) {
        super("exit " + code);
        this.code = code;
    }
}

function toHex(v: string | Uint8Array): string {
    return typeof v === "string" ? v : Array.from(v, (b) => b.toString(16).padStart(2, "0")).join("");
}

function correctionArgs(c: Correction | undefined): string[] {
    return c ? [c.path, String(c.offset), toHex(c.old), toHex(c.new)] : [];
}

export class RootfsRepair {
    private module: WebAssembly.Module;

    private constructor(module: WebAssembly.Module) {
        this.module = module;
    }

    /** Compile rootfs-repair.wasm, given as bytes or an already compiled module. */
    static async load(wasm: BufferSource | WebAssembly.Module): Promise<RootfsRepair> {
        return new RootfsRepair(wasm instanceof WebAssembly.Module ? wasm : await WebAssembly.compile(wasm));
    }

    /** Print and check an image's header and root filesystem. */
    info(image: Uint8Array): Result {
        return this.run(["info", "/image.bl7"], { "image.bl7": image });
    }

    /** Apply `correction` to `stock`. Without one, only the header is redone (unsigned, no trailer). */
    repair(stock: Uint8Array, correction?: Correction): Result {
        return this.run(["repair", "/stock.bl7", "/out.bl7", ...correctionArgs(correction)], { "stock.bl7": stock }, "out.bl7");
    }

    /** Prove that `repaired` differs from `stock` only by `correction` (or, without one, only in the header). */
    verify(stock: Uint8Array, repaired: Uint8Array, correction?: Correction): Result {
        return this.run(["verify", "/stock.bl7", "/out.bl7", ...correctionArgs(correction)],
            { "stock.bl7": stock, "out.bl7": repaired });
    }

    private run(args: string[], inputs: Record<string, Uint8Array>, output?: string): Result {
        const files = new Map<string, MemFile>();
        let nextIno = 1;
        for (const name of Object.keys(inputs))
            files.set(name, { data: inputs[name], size: inputs[name].length, ino: nextIno++ });
        const open = new Map<number, OpenFile>();
        let nextFd = 4;
        let log = "";
        let memory!: WebAssembly.Memory;
        const text = new TextEncoder();
        const argv = ["rootfs-repair", ...args].map((a) => text.encode(a + "\0"));
        const view = () => new DataView(memory.buffer);
        const bytes = () => new Uint8Array(memory.buffer);
        const path = (ptr: number, len: number) =>
            new TextDecoder().decode(bytes().subarray(ptr, ptr + len)).replace(/^(\.?\/)+/, "");

        const filestat = (ptr: number, type: number, size: number, ino: number) => {
            bytes().fill(0, ptr, ptr + 64);
            const v = view();
            v.setBigUint64(ptr, 1n, true);
            v.setBigUint64(ptr + 8, BigInt(ino), true);
            v.setUint8(ptr + 16, type);
            v.setBigUint64(ptr + 24, 1n, true);
            v.setBigUint64(ptr + 32, BigInt(size), true);
        };

        const wasi = {
            args_sizes_get: (argcPtr: number, sizePtr: number) => {
                view().setUint32(argcPtr, argv.length, true);
                view().setUint32(sizePtr, argv.reduce((n, a) => n + a.length, 0), true);
                return ESUCCESS;
            },
            args_get: (argvPtr: number, bufPtr: number) => {
                for (const a of argv) {
                    view().setUint32(argvPtr, bufPtr, true);
                    bytes().set(a, bufPtr);
                    argvPtr += 4;
                    bufPtr += a.length;
                }
                return ESUCCESS;
            },
            // One preopened directory, "/", as descriptor 3.
            fd_prestat_get: (fd: number, ptr: number) => {
                if (fd !== 3)
                    return EBADF;
                view().setUint32(ptr, 0, true);
                view().setUint32(ptr + 4, 1, true);
                return ESUCCESS;
            },
            fd_prestat_dir_name: (fd: number, ptr: number, len: number) => {
                if (fd !== 3 || len < 1)
                    return EBADF;
                bytes()[ptr] = 0x2f;
                return ESUCCESS;
            },
            fd_fdstat_get: (fd: number, ptr: number) => {
                if (fd > 3 && !open.has(fd))
                    return EBADF;
                bytes().fill(0, ptr, ptr + 24);
                view().setUint8(ptr, fd < 3 ? FILETYPE_CHAR : fd === 3 ? FILETYPE_DIR : FILETYPE_FILE);
                view().setBigUint64(ptr + 8, 0xffffffffffffffffn, true);
                view().setBigUint64(ptr + 16, 0xffffffffffffffffn, true);
                return ESUCCESS;
            },
            fd_filestat_get: (fd: number, ptr: number) => {
                const f = open.get(fd);
                if (f)
                    filestat(ptr, FILETYPE_FILE, f.file.size, f.file.ino);
                else if (fd <= 3)
                    filestat(ptr, fd === 3 ? FILETYPE_DIR : FILETYPE_CHAR, 0, 0);
                else
                    return EBADF;
                return ESUCCESS;
            },
            path_filestat_get: (_fd: number, _flags: number, pathPtr: number, pathLen: number, ptr: number) => {
                const f = files.get(path(pathPtr, pathLen));
                if (!f)
                    return ENOENT;
                filestat(ptr, FILETYPE_FILE, f.size, f.ino);
                return ESUCCESS;
            },
            path_open: (_fd: number, _dirflags: number, pathPtr: number, pathLen: number, oflags: number,
                        _rights: bigint, _inheriting: bigint, _fdflags: number, fdPtr: number) => {
                const name = path(pathPtr, pathLen);
                let f = files.get(name);
                if (!f && !(oflags & OFLAG_CREAT))
                    return ENOENT;
                if (!f || (oflags & OFLAG_TRUNC)) {
                    f = { data: new Uint8Array(0), size: 0, ino: f ? f.ino : nextIno++ };
                    files.set(name, f);
                }
                open.set(nextFd, { file: f, pos: 0 });
                view().setUint32(fdPtr, nextFd++, true);
                return ESUCCESS;
            },
            fd_close: (fd: number) => (open.delete(fd) || fd <= 3 ? ESUCCESS : EBADF),
            fd_seek: (fd: number, offset: bigint, whence: number, newPtr: number) => {
                const f = open.get(fd);
                if (!f)
                    return EBADF;
                const base = whence === 0 ? 0 : whence === 1 ? f.pos : whence === 2 ? f.file.size : -1;
                const pos = base + Number(offset);
                if (base < 0 || pos < 0)
                    return EINVAL;
                f.pos = pos;
                view().setBigUint64(newPtr, BigInt(pos), true);
                return ESUCCESS;
            },
            fd_read: (fd: number, iovs: number, iovsLen: number, nreadPtr: number) => {
                const f = open.get(fd);
                if (!f)
                    return EBADF;
                let total = 0;
                for (let i = 0; i < iovsLen; i++) {
                    const ptr = view().getUint32(iovs + 8 * i, true), len = view().getUint32(iovs + 8 * i + 4, true);
                    const n = Math.max(0, Math.min(len, f.file.size - f.pos));
                    bytes().set(f.file.data.subarray(f.pos, f.pos + n), ptr);
                    f.pos += n;
                    total += n;
                    if (n < len)
                        break;
                }
                view().setUint32(nreadPtr, total, true);
                return ESUCCESS;
            },
            fd_write: (fd: number, iovs: number, iovsLen: number, nwrittenPtr: number) => {
                const f = open.get(fd);
                if (!f && fd !== 1 && fd !== 2)
                    return EBADF;
                let total = 0;
                for (let i = 0; i < iovsLen; i++) {
                    const ptr = view().getUint32(iovs + 8 * i, true), len = view().getUint32(iovs + 8 * i + 4, true);
                    const chunk = bytes().subarray(ptr, ptr + len);
                    if (!f) {
                        log += new TextDecoder().decode(chunk);
                    } else {
                        const end = f.pos + len;
                        if (end > f.file.data.length) {
                            const grown = new Uint8Array(Math.max(end, f.file.data.length * 2, 65536));
                            grown.set(f.file.data.subarray(0, f.file.size));
                            f.file.data = grown;
                        }
                        f.file.data.set(chunk, f.pos);
                        f.pos = end;
                        f.file.size = Math.max(f.file.size, end);
                    }
                    total += len;
                }
                view().setUint32(nwrittenPtr, total, true);
                return ESUCCESS;
            },
            path_rename: (_oldFd: number, oldPtr: number, oldLen: number, _newFd: number, newPtr: number, newLen: number) => {
                const from = path(oldPtr, oldLen), f = files.get(from);
                if (!f)
                    return ENOENT;
                files.delete(from);
                files.set(path(newPtr, newLen), f);
                return ESUCCESS;
            },
            path_unlink_file: (_fd: number, pathPtr: number, pathLen: number) =>
                files.delete(path(pathPtr, pathLen)) ? ESUCCESS : ENOENT,
            proc_exit: (code: number) => {
                throw new Exit(code);
            },
        };

        const instance = new WebAssembly.Instance(this.module, { wasi_snapshot_preview1: wasi });
        memory = instance.exports.memory as WebAssembly.Memory;
        let exitCode = 0;
        try {
            (instance.exports._start as () => void)();
        } catch (e) {
            if (!(e instanceof Exit))
                throw e;
            exitCode = e.code;
        }
        const result: Result = { ok: exitCode === 0, exitCode, log };
        const out = output ? files.get(output) : undefined;
        if (exitCode === 0 && out)
            result.image = out.data.slice(0, out.size);
        return result;
    }
}
