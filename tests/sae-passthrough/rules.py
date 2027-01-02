#!/usr/bin/env python3
"""The sae-passthrough rules, read out of src/mips/wlanpatch.c.

The tests must run the words the module writes, not words of their own: the
first device run failed because the module's `beql` compared the wrong register
while the tests assembled a correct one themselves.  Everything the tests apply
to the driver bytes therefore comes from here.
"""
import os
import re
import shutil
import struct
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
C_SOURCE = os.path.join(HERE, "..", "..", "src", "mips", "wlanpatch.c")


class Rule:
    def __init__(self, name, sig, mask, edits):
        self.name, self.sig, self.mask, self.edits = name, sig, mask, edits

    def find(self, data):
        """Offset of the single masked match in `data`, or None (absent or ambiguous)."""
        hits = []
        n = len(self.sig)
        if all(self.mask):
            i = data.find(self.sig)
            while i >= 0:
                hits.append(i)
                i = data.find(self.sig, i + 1)
        else:
            for i in range(len(data) - n + 1):
                if all(not m or data[i + j] == self.sig[j] for j, m in enumerate(self.mask)):
                    hits.append(i)
        return hits[0] if len(hits) == 1 else None


def _load():
    with open(C_SOURCE) as fh:
        text = fh.read()
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    arrays = {}
    for m in re.finditer(r"static const u8 (\w+)\[\d*\] = \{(.*?)\};", text, re.S):
        arrays[m.group(1)] = bytes(int(x, 0) for x in re.findall(r"0x[0-9a-fA-F]+|\d+", m.group(2)))
    edits = {}
    for m in re.finditer(r"static const struct edit (\w+)\[\] = \{(.*?)\};", text, re.S):
        edits[m.group(1)] = [(int(o, 0), int(s, 16), int(p, 16)) for o, s, p in
                             re.findall(r"\{\s*(\w+),\s*(0x[0-9a-fA-F]+)u?,\s*(0x[0-9a-fA-F]+)u?\s*\}", m.group(2))]
    rules = []
    for m in re.finditer(r'\{\s*"((?:ft-)?sae-[\w-]+)",\s*(\w+),\s*(\w+),\s*sizeof\(\w+\),\s*(\w+),\s*(\d+)\s*\}', text):
        name, sig, mask, ed, n = m.groups()
        assert len(edits[ed]) == int(n), "%s: n_edits %s, %d edits" % (ed, n, len(edits[ed]))
        assert len(arrays[sig]) == len(arrays[mask]), sig
        rules.append(Rule(name, arrays[sig], arrays[mask], edits[ed]))
    return rules


RULES = _load()
FT = {r.name: r for r in RULES if r.name.startswith("ft-")}         # 802.11r for WPA3
RULES = [r for r in RULES if r.name not in FT]
RECV = [r for r in RULES if r.name == "sae-recv"]          # one variant per ni register
RODATA = next(r for r in RULES if r.name == "sae-rodata")
PARSE = next(r for r in RULES if r.name == "sae-parse")
PARSE_2007 = next(r for r in RULES if r.name == "sae-parse-2007")
RECV_9123 = next(r for r in RULES if r.name == "sae-recv-9123")     # ZoneDirector 9.12.3
PARSE_9123 = next(r for r in RULES if r.name == "sae-parse-9123")
ALL_RECV = RECV + [RECV_9123]
assert len(RECV) == 2 and len(RULES) == 7, "sae rules in wlanpatch.c"
FT_1012 = [(FT["ft-sae-beacon"], "ft_sae_beacon_1012"), (FT["ft-sae-parse"], "ft_sae_parse_1012")]
FT_9123 = [(FT["ft-sae-beacon-9123"], "ft_sae_beacon_9123"), (FT["ft-sae-parse-9123"], "ft_sae_parse_9123")]
FT_2007 = [(FT["ft-sae-beacon-2007"], None), (FT["ft-sae-parse-2007"], None), (FT["ft-sae-idx-2007"], None)]
assert len(FT) == 7, "ft-sae rules in wlanpatch.c"


def ft_code():
    """The module's own routines, assembled from its source: (bytes, {name: offset}); None without a MIPS assembler."""
    tool = "mips-linux-gnu-"
    if not shutil.which(tool + "as"):
        return None
    with open(C_SOURCE) as fh:
        text = fh.read()
    block = text[text.index("/* ---- code: ft-sae"):]
    block = block[block.index("__asm__("):block.index("\n);")]
    asm = "".join(re.findall(r'^"(.*)"$', block, re.M)).replace("\\n", "\n").replace("\\\\", "\\")
    with tempfile.TemporaryDirectory() as d:
        o, b = os.path.join(d, "c.o"), os.path.join(d, "c.bin")
        subprocess.run([tool + "as", "-EB", "-mips32r2", "-mabi=32", "-o", o], input=asm, text=True, check=True)
        subprocess.run([tool + "objcopy", "-O", "binary", "-j", ".text", o, b], check=True)
        names = subprocess.run([tool + "nm", o], capture_output=True, text=True, check=True).stdout
        with open(b, "rb") as fh:
            return fh.read(), {n: int(a, 16) for a, _, n in (x.split() for x in names.splitlines()) if n.startswith("ft_")}


def ft_words(rule, code):
    """[(offset, stock, word written)] of an ft-sae rule whose routine is at `code`, as ft_sae_apply() fills them in."""
    if code is None:
        return [(off, stock, patched) for off, stock, patched in rule.edits]
    halves = [((code + 0x8000) >> 16) & 0xFFFF, code & 0xFFFF]
    return [(off, stock, patched | halves[i] if i < 2 else patched) for i, (off, stock, patched) in enumerate(rule.edits)]
