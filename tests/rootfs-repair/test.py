#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Tests rootfs-repair (src/rootfs-repair) on an image built here (no vendor
firmware) and, when STOCK_BL7 names a stock .bl7, on that image too.
Run through run.sh, which builds the tool and supplies:

  RR         the command that runs the tool, e.g. "qemu-arm out/rootfs-repair/rootfs-repair-arm"
  XZMINIDEC  optional: xz-embedded's xzminidec, the decoder the Linux kernel uses
  WORKDIR    optional scratch directory
"""
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
RR = os.environ["RR"].split()
KO = "lib/modules/4.4.60/net/wifi_3_0.ko"
BS = 262144
failed = 0


def check(name, ok, detail=""):
    global failed
    print("%s  %s%s" % ("ok  " if ok else "FAIL", name, ("\n" + detail) if detail and not ok else ""), flush=True)
    if not ok:
        failed += 1


def rr(*args):
    p = subprocess.run(RR + [str(a) for a in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.returncode, p.stdout.decode("utf-8", "replace")


def hostcheck(stock, repaired, work, *corr):
    p = subprocess.run([sys.executable, os.path.join(HERE, "hostcheck.py"), stock, repaired, work] + [str(c) for c in corr],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.returncode, p.stdout.decode("utf-8", "replace")


def cksum(hdr):
    h = bytearray(hdr)
    h[0x2A:0x2C] = b"\0\0"
    s = 0
    for i in range(0, len(h), 2):
        s += (h[i] << 8) | h[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def wrap(payload_kernel, rootfs, image_type, trailer):
    payload = payload_kernel + rootfs
    h = bytearray(160)
    h[0:4] = b"RCKS"
    struct.pack_into(">I", h, 0x04, 160 + len(payload_kernel))
    h[0x09] = 160
    h[0x0A:0x0C] = b"l7"
    struct.pack_into(">I", h, 0x10, len(payload))
    struct.pack_into(">I", h, 0x14, 1700000002)
    h[0x18:0x28] = hashlib.md5(payload).digest()
    struct.pack_into(">H", h, 0x28, 4)
    h[0x2C:0x2C + 12] = b"200.19.0.0.1"
    struct.pack_into(">I", h, 0x84, image_type)
    struct.pack_into(">H", h, 0x2A, cksum(h))
    return bytes(h) + payload + trailer


def reseal(image):
    """The image with its MD5 and header checksum redone."""
    d = bytearray(image)
    d[0x18:0x28] = hashlib.md5(bytes(d[160:160 + struct.unpack_from(">I", d, 0x10)[0]])).digest()
    struct.pack_into(">H", d, 0x2A, cksum(bytes(d[:160])))
    return bytes(d)


def code_like(n, seed):
    """Compressible bytes that look like fixed-width instructions with operands."""
    out = bytearray()
    x = seed
    while len(out) < n:
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        out += struct.pack("<I", 0xE3000000 | ((x >> 8) & 0x0FFF0F)) if x & 3 else struct.pack("<I", 0xE1A00000 | (x & 0xF00F))
    return bytes(out[:n])


def make_stock(work, comp=("-comp", "xz")):
    """A signed-type image (image_type 2, with a trailer) around a small squashfs."""
    tree = os.path.join(work, "src")
    os.makedirs(os.path.join(tree, os.path.dirname(KO)))
    os.makedirs(os.path.join(tree, "etc"))
    os.makedirs(os.path.join(tree, "dev"))
    os.makedirs(os.path.join(tree, "bin"))
    open(os.path.join(tree, KO), "wb").write(code_like(3 * BS + 70000, 7))
    seed = hashlib.sha256(b"seed").digest()
    open(os.path.join(tree, "bin/blob"), "wb").write(
        b"".join(hashlib.sha256(seed + struct.pack("<I", i)).digest() for i in range(2 * BS // 32 + 1000)))
    open(os.path.join(tree, "etc/version"), "w").write("200.19.0.0.1\n")
    open(os.path.join(tree, "etc/copy"), "w").write("200.19.0.0.1\n")
    os.symlink("version", os.path.join(tree, "etc/link"))
    os.symlink("lib", os.path.join(tree, "lnk"))
    for n in ("a", "b"):
        open(os.path.join(tree, "etc", n), "wb").write(code_like(BS + 100, 9))
    os.remove(os.path.join(tree, "etc/b"))
    os.link(os.path.join(tree, "etc/a"), os.path.join(tree, "etc/b"))
    open(os.path.join(tree, "etc/big"), "wb").write(code_like(BS + 100, 11))
    os.mknod(os.path.join(tree, "dev/null"), 0o666 | 0o020000, os.makedev(1, 3))
    os.chmod(os.path.join(tree, "etc/version"), 0o640)
    os.chown(os.path.join(tree, "etc/copy"), 12, 34)
    for root, dirs, files in os.walk(tree):
        for n in dirs + files:
            os.utime(os.path.join(root, n), (1700000000, 1700000000), follow_symlinks=False)
    os.utime(tree, (1700000000, 1700000000))
    img = os.path.join(work, "src.img")
    subprocess.run(["mksquashfs", tree, img, "-noappend", "-no-progress", "-b", str(BS), "-mkfs-time", "1700000001",
                    *comp], check=True, stdout=subprocess.DEVNULL)
    kernel = b"KERNEL" * 1000
    kernel += b"\xff" * (0x10000 - 160 - len(kernel))
    stock = os.path.join(work, "stock.bl7")
    open(stock, "wb").write(wrap(kernel, open(img, "rb").read(), 2, b"TRAILER" * 100))
    shutil.rmtree(tree)
    return stock


def file_bytes(stock, rel, work):
    img = os.path.join(work, "peek.img")
    d = open(stock, "rb").read()
    open(img, "wb").write(d[struct.unpack_from(">I", d, 4)[0]:160 + struct.unpack_from(">I", d, 0x10)[0]])
    return subprocess.run(["unsquashfs", "-cat", img, rel], stdout=subprocess.PIPE, check=True).stdout


def blocks(text, image):
    """[(image offset, length)] of the blocks the tool reports it replaced."""
    nxt = struct.unpack_from(">I", image, 4)[0]
    return [(nxt + int(a, 16), int(b)) for a, b in re.findall(r"block        rootfs 0x([0-9A-F]+), (\d+) bytes", text)]


def suite(name, stock, work, offsets, stored_file=None, small_file=None, second_file=None, linked_file=None):
    out = lambda n: os.path.join(work, n)
    sd = open(stock, "rb").read()
    binl7 = struct.unpack_from(">I", sd, 0x10)[0]
    ko = file_bytes(stock, KO, work)

    rc, txt = rr("info", stock)
    check(name + ": info accepts the stock image", rc == 0, txt)

    # Null round trip: only the header fields change.
    rc, txt = rr("repair", stock, out("null.bl7"))
    check(name + ": null repair builds", rc == 0, txt)
    nd = open(out("null.bl7"), "rb").read()
    check(name + ": null repair keeps every payload byte", nd[160:] == sd[160:160 + binl7])
    check(name + ": output is unsigned with no trailer", nd[0x84:0x8C] == bytes(8) and len(nd) == 160 + binl7)
    check(name + ": payload MD5 and header checksum recompute",
          hashlib.md5(nd[160:]).digest() == nd[0x18:0x28] and cksum(nd[:160]) == struct.unpack_from(">H", nd, 0x2A)[0])
    hdr_same = all(nd[i] == sd[i] for i in range(160) if not (0x18 <= i < 0x28 or 0x2A <= i < 0x2C or 0x84 <= i < 0x8C))
    check(name + ": every other header byte equals stock", hdr_same)
    rc, txt = rr("verify", stock, out("null.bl7"))
    check(name + ": verify passes the null repair", rc == 0 and "changed      nothing" in txt, txt)
    rc, txt = hostcheck(stock, out("null.bl7"), work)
    check(name + ": independent unpack finds every entry identical", rc == 0, txt)

    # A 4-byte correction at each offset.
    first = None
    for off in offsets:
        old = ko[off:off + 4]
        new = bytes(b ^ 0xFF for b in old)
        corr = (KO, off, old.hex(), new.hex())
        tag = "%s: correction at offset %d" % (name, off)
        rc, txt = rr("repair", stock, out("fix.bl7"), *corr)
        check(tag + " builds", rc == 0, txt)
        if rc:
            continue
        for line in txt.splitlines():
            if line.startswith("encoded"):
                print("      " + line)
        fd = open(out("fix.bl7"), "rb").read()
        spans = blocks(txt, sd)
        outside = [i for i in range(160, min(len(fd), len(sd))) if fd[i] != sd[i] and not any(a <= i < a + l for a, l in spans)]
        check(tag + ": image differs from stock only inside the block and the header fields",
              len(fd) == 160 + binl7 and not outside and bool(spans), "blocks %r, %d bytes outside" % (spans, len(outside)))
        rc, txt2 = rr("verify", stock, out("fix.bl7"), *corr)
        check(tag + ": verify passes and names the file and bytes",
              rc == 0 and "changed      %s: 4 byte(s) at offset %d: %s -> %s" % corr in txt2, txt2)
        rc, txt2 = rr("repair", stock, out("fix2.bl7"), *corr)
        check(tag + ": deterministic", rc == 0 and open(out("fix2.bl7"), "rb").read() == fd)
        if os.environ.get("XZMINIDEC"):
            for a, l in spans:
                p = subprocess.run([os.environ["XZMINIDEC"]], input=fd[a:a + l], stdout=subprocess.PIPE)
                q = subprocess.run(["xz", "-dc"], input=fd[a:a + l], stdout=subprocess.PIPE)
                check(tag + ": the kernel's xz decoder reads the new block",
                      p.returncode == 0 and p.stdout == q.stdout and len(q.stdout) > 0)
        if first is None or off == offsets[len(offsets) // 2]:
            rc, txt2 = hostcheck(stock, out("fix.bl7"), work, *corr)
            check(tag + ": independent unpack finds only that file, only those bytes", rc == 0, txt2)
        if first is None:
            first = corr
            shutil.copy(out("fix.bl7"), out("first.bl7"))

    off, oldhex, newhex = first[1], first[2], first[3]

    # Guards: nothing is written when a correction is refused.
    def refused(what, want, *corr):
        rc, txt = rr("repair", stock, out("no.bl7"), *corr)
        check("%s: repair refuses %s" % (name, what),
              rc == 2 and want in txt and not os.path.exists(out("no.bl7")) and not os.path.exists(out("no.bl7.part")), txt)

    refused("wrong current bytes", "correction refused", KO, off, newhex, oldhex)
    refused("a path that is not in the image", "is not in this image", KO + "x", off, oldhex, newhex)
    refused("a path with ..", "component", "etc/../" + KO, off, oldhex, newhex)
    refused("a directory", "not a regular file", os.path.dirname(KO), off, oldhex, newhex)
    refused("an offset past the end", "past the end", KO, len(ko) - 2, oldhex, newhex)
    refused("old and new of different length", "same length", KO, off, oldhex, newhex + "00")
    refused("bad hex", "hex", KO, off, "zz", "00")
    if small_file:
        b = file_bytes(stock, small_file, work)[:1]
        refused("a file kept in a shared fragment block", "fragment", small_file, 0, b.hex(), bytes([b[0] ^ 1]).hex())
    if linked_file:
        b = file_bytes(stock, linked_file, work)[:1]
        refused("a file with hard links", "hard links", linked_file, 0, b.hex(), bytes([b[0] ^ 1]).hex())
        refused("a path through a symbolic link", "is not in this image", "lnk/" + KO[4:], off, oldhex, newhex)
    rc, txt = rr("repair", stock, stock, *first)
    check(name + ": repair refuses to overwrite its input", rc == 2 and open(stock, "rb").read() == sd, txt)
    bad = bytearray(sd)
    bad[200] ^= 1
    open(out("corrupt.bl7"), "wb").write(bytes(bad))
    rc, txt = rr("repair", out("corrupt.bl7"), out("no.bl7"))
    check(name + ": repair refuses a stock image whose MD5 does not match", rc == 2 and "payload MD5" in txt, txt)

    if stored_file:
        sb = file_bytes(stock, stored_file, work)
        corr = (stored_file, 5000, sb[5000:5004].hex(), bytes(b ^ 0xFF for b in sb[5000:5004]).hex())
        rc, txt = rr("repair", stock, out("stored.bl7"), *corr)
        rc2, txt2 = rr("verify", stock, out("stored.bl7"), *corr)
        check(name + ": correction in a block stored uncompressed builds and verifies", rc == 0 and rc2 == 0, txt + txt2)
        rc, txt2 = hostcheck(stock, out("stored.bl7"), work, *corr)
        check(name + ": independent unpack agrees for the stored block", rc == 0, txt2)

    # The verifier must reject everything that is not exactly the correction.
    fd = open(out("first.bl7"), "rb").read()

    def rejected(what, image, *corr):
        open(out("v.bl7"), "wb").write(image)
        rc, txt = rr("verify", stock, out("v.bl7"), *corr)
        check("%s: verify rejects %s" % (name, what), rc == 1 and "FAIL" in txt, "exit %d\n%s" % (rc, txt))

    rejected("the stock bytes when a correction is claimed", nd, *first)
    rejected("a corrected image when no correction is claimed", fd)
    rejected("a corrected image against other claimed bytes", fd, KO, off, oldhex, "00" * 4)
    rejected("a corrected image against another offset in the same block", fd, KO, off + 8,
             ko[off + 8:off + 12].hex(), bytes(b ^ 0xFF for b in ko[off + 8:off + 12]).hex())
    x = bytearray(fd)
    x[170] ^= 1
    rejected("a changed kernel byte, MD5 redone", reseal(bytes(x)), *first)
    x = bytearray(fd)
    x[-1] ^= 1
    rejected("a changed rootfs byte elsewhere, MD5 redone", reseal(bytes(x)), *first)
    rejected("a changed rootfs byte, MD5 not redone", bytes(x), *first)
    x = bytearray(fd)
    x[0x14] ^= 1
    rejected("another header field changed", reseal(bytes(x)), *first)
    rejected("a trailer", fd + b"TRAILER", *first)
    x = bytearray(fd)
    struct.pack_into(">I", x, 0x84, 2)
    rejected("a signed image type", reseal(bytes(x)), *first)
    x = bytearray(fd)
    struct.pack_into(">I", x, 0x10, binl7 + 4096)
    rejected("a longer payload", reseal(bytes(x) + bytes(4096)), *first)
    if second_file:
        b = file_bytes(stock, second_file, work)
        o2 = len(b) // 2
        rc, txt = rr("repair", out("first.bl7"), out("two.bl7"), second_file, o2, b[o2:o2 + 1].hex(), bytes([b[o2] ^ 1]).hex())
        check(name + ": (setup) image with a second file changed", rc == 0, txt)
        rejected("an image where a second file changed", open(out("two.bl7"), "rb").read(), *first)


def malformed(work):
    """Images that are damaged or unusual: each is refused, with no crash and nothing written."""
    out = lambda n: os.path.join(work, n)

    def mk(name, files, *opts):
        tree = out(name + ".tree")
        os.mkdir(tree)
        for n, d in files.items():
            open(os.path.join(tree, n), "wb").write(d)
        subprocess.run(["mksquashfs", tree, out(name + ".sq"), "-noappend", "-no-progress", "-comp", "xz", "-b", str(BS),
                        *opts], check=True, stdout=subprocess.DEVNULL)
        shutil.rmtree(tree)
        open(out(name + ".bl7"), "wb").write(wrap(b"K" * (0x10000 - 160), open(out(name + ".sq"), "rb").read(), 0, b""))
        return bytearray(open(out(name + ".bl7"), "rb").read())

    def refused(what, want, cmd, image, *corr):
        path = image if isinstance(image, str) else out("bad.bl7")
        if not isinstance(image, str):
            open(path, "wb").write(reseal(bytes(image)))
        before = open(path, "rb").read()
        args = [cmd, path] + ([out("bad.out")] if cmd != "info" else []) + list(corr)
        rc, txt = rr(*args)
        check("malformed: %s" % what, rc == 2 and want in txt and not os.path.exists(out("bad.out"))
              and open(path, "rb").read() == before, "exit %d\n%s" % (rc, txt))

    def file_inode(d, size):
        """Offset of the basic file inode whose file is SIZE bytes (inode table stored uncompressed)."""
        pat = struct.pack("<III", 0xFFFFFFFF, 0, size)
        i = d.find(pat, struct.unpack_from(">I", d, 4)[0])
        assert i > 0 and d.find(pat, i + 1) < 0
        return i - 20

    # Two identical files share their data blocks.
    blob = code_like(BS + 5000, 3)
    mk("dup", {"a.ko": blob, "b.ko": blob})
    refused("a block shared by two identical files is not rewritten", "shared with another file", "repair",
            out("dup.bl7"), "a.ko", 100, blob[100:104].hex(), bytes(x ^ 255 for x in blob[100:104]).hex())

    # next_image near 2^32.
    d = mk("wrap", {"f": code_like(9000, 1)})
    struct.pack_into(">I", d, 4, 0xFFFFFFF0)
    refused("info refuses a next_image beyond the file", "do not fit", "info", d)
    refused("repair refuses a next_image beyond the file", "do not fit", "repair", d)

    # A stored block whose length is not the file's length there.
    f = code_like(BS, 5)
    d = mk("stored", {"a": f, "z": os.urandom(1500000)}, "-noI", "-noD", "-noF", "-no-fragments")
    struct.pack_into("<I", d, file_inode(d, BS) + 32, (1 << 24) | 1200000)
    refused("a stored block longer than a block", "stored block", "repair", d, "a", 100, f[100:104].hex(), "00000000")

    # A file size larger than its one block decodes to.
    f = code_like(5000, 5)
    d = mk("short", {"a": f}, "-noI", "-no-fragments")
    struct.pack_into("<I", d, file_inode(d, 5000) + 28, 200000)
    refused("a block shorter than the file size says", "decodes to", "repair", d, "a", 100000, "deadbeef", "00000000")

    # An extended file inode (the file has an extended attribute) whose 64-bit block position wraps.
    f = code_like(BS + 5000, 8)
    d = mk("far", {"a": f}, "-noI", "-no-fragments", "-p", "a x user.t=1")
    base = struct.unpack_from(">I", d, 4)[0]
    table = base + struct.unpack_from("<Q", d, base + 64)[0]
    hits = [i for i in range(table, len(d) - 64)
            if struct.unpack_from("<H", d, i)[0] == 9 and struct.unpack_from("<Q", d, i + 24)[0] == len(f)]
    assert len(hits) == 1
    struct.pack_into("<Q", d, hits[0] + 16, (1 << 64) - 0x800000)
    struct.pack_into("<I", d, hits[0] + 56, 0x800060)
    refused("a block position that wraps", "outside the data area", "repair", d, "a", 100, f[100:101].hex(), "00")

    # STOCK named as OUT would be named while it is written.
    mk("part", {"a": code_like(9000, 1)})
    shutil.copy(out("part.bl7"), out("bad.out.part"))
    before = open(out("bad.out.part"), "rb").read()
    rc, txt = rr("repair", out("bad.out.part"), out("bad.out"))
    check("malformed: repair refuses a stock image named OUT.part", rc == 2 and "is the input image" in txt
          and open(out("bad.out.part"), "rb").read() == before and not os.path.exists(out("bad.out")), "exit %d\n%s" % (rc, txt))

    # A leading zero does not make an offset octal.
    mk("oct", {"a": code_like(BS + 100, 4)}, "-no-fragments")
    f = code_like(BS + 100, 4)
    rc, txt = rr("repair", out("oct.bl7"), out("oct.out"), "a", "0100", f[100:102].hex(), "0000")
    check("malformed: an offset with a leading zero is decimal", rc == 0 and "offset 100:" in txt, "exit %d\n%s" % (rc, txt))


def main():
    if os.geteuid() != 0:
        sys.exit("run as root (tests/rootfs-repair/run.sh does this)")
    work = tempfile.mkdtemp(prefix="rootfs-repair-test.", dir=os.environ.get("WORKDIR") or None)
    try:
        stock = make_stock(work)
        suite("synthetic", stock, work, [100, BS - 2, BS + 5000, 3 * BS + 69000],
              stored_file="bin/blob", small_file="etc/version", second_file="etc/big", linked_file="etc/a")

        mwork = os.path.join(work, "malformed")
        os.mkdir(mwork)
        malformed(mwork)

        gz = os.path.join(work, "gz")
        os.mkdir(gz)
        rc, txt = rr("info", make_stock(gz, comp=("-comp", "gzip")))
        check("an image that is not xz is refused", rc == 2 and "xz" in txt, txt)

        real = os.environ.get("STOCK_BL7")
        if real:
            rwork = os.path.join(work, "real")
            os.mkdir(rwork)
            suite("stock image", real, rwork, [100, 300000, 600000, 776948, 800000, 1100000, 1400000],
                  small_file="etc/version", second_file="bin/busybox")
        else:
            print("skip  stock image tests (set STOCK_BL7=/path/to/stock.bl7)")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("%s" % ("ALL PASSED" if not failed else "%d FAILED" % failed))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
