#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
hostcheck.py - an independent check of rootfs-repair's output, for the tests.

  hostcheck.py STOCK.bl7 REPAIRED.bl7 WORKDIR [PATH OFFSET OLDHEX NEWHEX]

It shares no code with the tool. Both root filesystems are unpacked with
unsquashfs and every entry is compared: type, mode, owner, time, size, device
numbers, link target, hard-link grouping, extended attributes and SHA-256. It
passes only if nothing differs, or, with a correction, if exactly that file
differs, in content only, by exactly those bytes. Needs root, and a WORKDIR on a
filesystem that holds extended attributes (ext4, not tmpfs).
"""
import hashlib
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile


def rootfs(path):
    d = open(path, "rb").read()
    nxt = struct.unpack_from(">I", d, 4)[0]
    end = 160 + struct.unpack_from(">I", d, 0x10)[0]
    return d[nxt:end]


def xattr_sets(fs):
    table = struct.unpack_from("<Q", fs, 56)[0]
    return 0 if table == 0xFFFFFFFFFFFFFFFF else struct.unpack_from("<I", fs, table + 8)[0]


def unpack(fs, work, name):
    img, tree = os.path.join(work, name + ".img"), os.path.join(work, name)
    open(img, "wb").write(fs)
    subprocess.run(["unsquashfs", "-no-progress", "-d", tree, img], check=True, stdout=subprocess.DEVNULL)
    return tree


def manifest(tree):
    out, inodes, with_xattrs = {}, {}, 0
    paths = [tree]
    for root, dirs, files in os.walk(tree):
        paths += [os.path.join(root, n) for n in dirs + files]
    for full in paths:
        st = os.lstat(full)
        kind = stat.S_IFMT(st.st_mode)
        reg = kind == stat.S_IFREG
        xattrs = tuple(sorted((k, os.getxattr(full, k, follow_symlinks=False))
                              for k in os.listxattr(full, follow_symlinks=False)))
        with_xattrs += bool(xattrs)
        rel = os.path.relpath(full, tree)
        out[rel] = [kind, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, int(st.st_mtime),
                    st.st_size if reg else 0, st.st_rdev if kind in (stat.S_IFCHR, stat.S_IFBLK) else 0,
                    os.readlink(full) if kind == stat.S_IFLNK else "", xattrs,
                    hashlib.sha256(open(full, "rb").read()).hexdigest() if reg else "", ()]
        if kind != stat.S_IFDIR and st.st_nlink > 1:
            inodes.setdefault(st.st_ino, []).append(rel)
    for names in inodes.values():
        for rel in names:
            out[rel][10] = tuple(sorted(names))
    return out, with_xattrs


FIELDS = ("type", "mode", "uid", "gid", "mtime", "size", "rdev", "link", "xattrs", "content", "hard links")


def main():
    if len(sys.argv) not in (4, 8) or os.geteuid() != 0:
        sys.exit("usage (as root): hostcheck.py STOCK REPAIRED WORKDIR [PATH OFFSET OLDHEX NEWHEX]")
    fa, fb = rootfs(sys.argv[1]), rootfs(sys.argv[2])
    corr = sys.argv[4:]
    work = tempfile.mkdtemp(prefix="hostcheck.", dir=sys.argv[3])
    bad = []
    try:
        ta, tb = unpack(fa, work, "stock"), unpack(fb, work, "repaired")
        (ma, xa), (mb, xb) = manifest(ta), manifest(tb)
        if xattr_sets(fa) and not xa:
            sys.exit("hostcheck: %s does not hold extended attributes; use ext4" % sys.argv[3])
        bad += ["missing: " + p for p in sorted(ma.keys() - mb.keys())]
        bad += ["added: " + p for p in sorted(mb.keys() - ma.keys())]
        changed = {p: [FIELDS[i] for i in range(11) if ma[p][i] != mb[p][i]] for p in ma.keys() & mb.keys()}
        changed = {p: f for p, f in changed.items() if f}
        if not corr:
            bad += ["%s: %s changed" % (p, ", ".join(f)) for p, f in sorted(changed.items())]
        else:
            path, off, old, new = corr[0], int(corr[1], 0), bytes.fromhex(corr[2]), bytes.fromhex(corr[3])
            if changed != {path: ["content"]}:
                bad.append("changed entries are %r, want only the content of %s" % (changed, path))
            else:
                a, b = open(os.path.join(ta, path), "rb").read(), open(os.path.join(tb, path), "rb").read()
                diff = [i for i in range(len(a)) if a[i] != b[i]]
                want = [off + i for i in range(len(old)) if old[i] != new[i]]
                if diff != want or a[off:off + len(old)] != old or b[off:off + len(new)] != new:
                    bad.append("%s differs at %r, want %r (%s -> %s)" % (path, diff[:16], want, old.hex(), new.hex()))
        print("hostcheck    %d entries unpacked from each image, %d with extended attributes" % (len(ma), xa))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    for b in bad[:20]:
        print("FAIL         " + b)
    print("hostcheck    " + ("FAILED" if bad else "OK"))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
