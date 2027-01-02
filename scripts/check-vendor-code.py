#!/usr/bin/env python3
"""Refuse pieces of a vendor's program in anything this repository publishes.

Usage: check-vendor-code.py [REV]      (default HEAD)

Looks at every file of every commit up to REV, not only at the last one: what is
in the history is public too. The short signatures and single words a patch needs
to find its place pass (the longest is 64 bytes); whole functions do not, in any
of the forms they came in or could come in: a hex string, bytes, 32-bit words,
base64, a disassembly, or a binary file.
"""
import hashlib
import re
import subprocess
import sys

BYTE = rb"[0-9a-fA-F]{2}"
GAP = rb"[\s,;:\"'\\|+]"
FORMS = [
    ("hex string", 100, "bytes", rb"(?:%s){100,}" % BYTE, lambda s: len(s) // 2),
    ("bytes", 80, "bytes", rb"(?:(?:0x|\\x)?%s%s+){80,}" % (BYTE, GAP),
     lambda s: len(re.findall(rb"%s(?=%s)" % (BYTE, GAP), s))),
    ("words", 32, "words", rb"(?:(?:0x)?[0-9a-fA-F]{8}[uUlL]*%s+){32,}" % GAP,
     lambda s: len(re.findall(rb"[0-9a-fA-F]{8}(?=[uUlL]*%s)" % GAP, s))),
    ("base64", 200, "characters", rb"[A-Za-z0-9+/]{200,}", len),
    ("disassembly", 24, "lines",
     rb"(?m)(?:^[ \t#*/>+|`-]*(?:0x)?[0-9a-f]{3,8}:?[ \t]+(?:[0-9a-f]{8}[ \t]+)?[a-z][a-z0-9.]{0,8}[ \t].*\n){24,}",
     lambda s: s.count(b"\n")),
]
FORMS = [(name, unit, re.compile(pattern), size) for name, _, unit, pattern, size in FORMS]
SHA256_TABLE = b"0x428a2f98"  # the standard's own 64 words, in tests/guest/sha256.c
AES_SBOX_SHA256 = "c2d8e5eed6cbebd8625fc18f81486a7733c04f9b0129ffbe974c68b90308b4f2"  # FIPS 197's own 256-byte S-box, in src/ftbridge/ftbridge_crypto.c


def findings(data):
    if b"\0" in data:
        yield "binary file, %d bytes" % len(data)
        return
    for name, unit, pattern, size in FORMS:
        for m in pattern.finditer(data):
            if name == "words" and m.group(0).startswith(SHA256_TABLE):
                continue
            if name == "bytes":
                raw = bytes(int(b, 16) for b in re.findall(rb"%s(?=%s)" % (BYTE, GAP), m.group(0)))
                if len(raw) == 256 and hashlib.sha256(raw).hexdigest() == AES_SBOX_SHA256:
                    continue
            yield "%s of %d %s in line %d" % (name, size(m.group(0)), unit, data.count(b"\n", 0, m.start()) + 1)


def files(rev):
    """(blob, path) of every file in the history of `rev`."""
    if subprocess.check_output(["git", "rev-parse", "--is-shallow-repository"]).strip() == b"true":
        sys.exit("check-vendor-code: only part of the history is here; fetch all of it")
    out = subprocess.check_output(["git", "rev-list", "--objects", rev, "--"]).decode("utf-8", "replace")
    listed = [line.split(" ", 1) for line in out.splitlines() if " " in line]
    if not listed:
        sys.exit("check-vendor-code: no files in %s" % rev)
    return listed


def main():
    rev = sys.argv[1] if len(sys.argv) > 1 else "HEAD"
    listed = files(rev)
    reader = subprocess.Popen(["git", "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    seen = bad = 0
    for blob, path in listed:
        reader.stdin.write(blob.encode() + b"\n")
        reader.stdin.flush()
        kind, size = reader.stdout.readline().split()[1:3]
        data = reader.stdout.read(int(size))
        reader.stdout.read(1)
        if kind != b"blob":
            continue
        seen += 1
        for what in findings(data):
            print("%s (%s): %s" % (path, blob[:8], what))
            bad += 1
    if bad:
        sys.exit("check-vendor-code: %d piece(s) that may be a vendor's code, nothing may be published" % bad)
    print("check-vendor-code: %d files, none with a vendor's code" % seen)


if __name__ == "__main__":
    main()
