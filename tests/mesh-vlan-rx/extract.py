#!/usr/bin/env python3
"""Cut the mesh-vlan-rx receive code out of a vendor wlan.ko into a small fixture.

Usage: extract.py NAME "FIRMWARE DESCRIPTION" wlan.ko > fixtures/NAME.json

The vendor drivers are not redistributable, so the tests run on these fixtures:
the few hundred bytes of ieee80211_input() around the VLAN de-padding site (and,
on ARM, check_l2uf_hw_padding()), their relocations, the sk_buff offsets the code
itself uses, and the SHA-256 of the driver they came from.  Addresses are offsets
in the driver's .text section.
"""
import hashlib
import json
import struct
import sys

ARM_TAIL = bytes.fromhex("bc30d3e1b33fbfe67330ffe6810c53e3")   # ldrh/rev16/uxth/cmp #0x8100
MIPS_HEAD = bytes.fromhex("9042000c9063000d000212000062182534028100")


class Ko:
    def __init__(self, data):
        d = self.d = data
        if d[:4] != b"\x7fELF" or d[4] != 1:
            raise SystemExit("not an ELF32 object")
        e = self.e = ">" if d[5] == 2 else "<"
        self.mach = struct.unpack_from(e + "H", d, 18)[0]
        shoff = struct.unpack_from(e + "I", d, 0x20)[0]
        entsize, num, strndx = struct.unpack_from(e + "HHH", d, 0x2E)
        self.sh = [struct.unpack_from(e + "10I", d, shoff + i * entsize) for i in range(num)]
        strs = self.body(strndx)
        self.names = [self.cstr(strs, s[0]) for s in self.sh]
        symtab = next(i for i, s in enumerate(self.sh) if s[1] == 2)
        self.strtab = self.body(self.sh[symtab][6])
        raw = self.body(symtab)
        self.syms = [struct.unpack_from(e + "IIIBBH", raw, i * 16) for i in range(len(raw) // 16)]
        self.text_index = self.names.index(".text")
        self.text = self.body(self.text_index)

    @staticmethod
    def cstr(table, off):
        return table[off:table.index(b"\0", off)].decode()

    def body(self, i):
        s = self.sh[i]
        return self.d[s[4]:s[4] + s[5]]

    def function(self, name):
        for s in self.syms:
            if s[5] == self.text_index and (s[3] & 0xF) == 2 and self.cstr(self.strtab, s[0]) == name:
                return s[1], s[2]
        raise SystemExit("no function " + name)

    def relocs(self, lo, hi):
        """Relocations of .text in [lo, hi): address, type, symbol, and the
        symbol's .text address when it is defined there."""
        out = []
        raw = self.body(self.names.index(".rel.text"))
        for i in range(len(raw) // 8):
            off, info = struct.unpack_from(self.e + "II", raw, i * 8)
            if not lo <= off < hi:
                continue
            sym = self.syms[info >> 8]
            name = self.cstr(self.strtab, sym[0]) or self.names[sym[5]]
            r = {"addr": off, "type": info & 0xFF, "sym": name}
            if sym[5] == self.text_index:
                r["text"] = sym[1]
            out.append(r)
        return out

    def build_id(self):
        i = self.names.index(".note.gnu.build-id") if ".note.gnu.build-id" in self.names else -1
        return self.body(i)[16:].hex() if i >= 0 else ""


def one(text, pattern):
    i = text.find(pattern)
    if i < 0 or text.find(pattern, i + 1) >= 0:
        raise SystemExit("site pattern absent or not unique")
    return i


def word(ko, addr):
    return struct.unpack_from(ko.e + "I", ko.text, addr)[0]


def arm(ko):
    site = one(ko.text, ARM_TAIL) - 4
    w = [word(ko, site + 4 * i) for i in range(12)]
    # ldr r3,[skb,#data] ... cmp #0x8100 ; bne +2 ; ldr r3,[vap,#flags] ; tst #0x40000000 ; bne guard
    assert w[0] & 0xFFF0F000 == 0xE5903000 and w[5] == 0x1A000002, "site shape"
    assert w[6] & 0xFFF0F000 == 0xE5903000 and w[7] == 0xE3130101, "flag test shape"
    assert w[8] >> 24 == 0x1A and w[11] >> 24 == 0xEB, "guard branch / deliver call shape"
    rel = w[8] & 0xFFFFFF
    guard = site + 32 + 8 + 4 * (rel - (1 << 24) if rel & 0x800000 else rel)
    deliver_args = site + 36
    end = guard
    while True:                         # the guarded path ends by branching back to the delivery
        x = word(ko, end)
        rel = x & 0xFFFFFF
        if x >> 24 == 0xEA and end + 8 + 4 * (rel - (1 << 24) if rel & 0x800000 else rel) == deliver_args:
            break
        end += 4
        assert end < guard + 4 * 64, "guarded path has no end"
    helper, helper_size = ko.function("check_l2uf_hw_padding")
    length = None
    for a in range(helper, helper + helper_size - 4, 4):   # ldr r3,[r0,#len] ; cmp r3,#0x19
        if word(ko, a) & 0xFFFFF000 == 0xE5903000 and word(ko, a + 4) == 0xE3530019:
            length = word(ko, a) & 0xFFF
    assert length, "skb->len not found"
    chunks = [("site", site, site + 48), ("guarded", guard, end + 4),
              ("check_l2uf_hw_padding", helper, helper + helper_size)]
    return {
        "arch": "arm", "site": site, "entry": site, "exit": site + 44,
        "layout": {"skb_reg": (w[0] >> 16) & 15, "data": w[0] & 0xFFF, "len": length,
                   "vap_reg": (w[6] >> 16) & 15, "flags": w[6] & 0xFFF, "mesh_flag": 0x40000000},
    }, chunks


def mips(ko):
    site = one(ko.text, MIPS_HEAD)
    w = [word(ko, site + 4 * i) for i in range(38)]
    entry = site - 0x68
    # lui v0,%hi(skb_pull) ; addiu sX,s5,.. ; addiu s0,v0,%lo ; andi v1,v1,0x400 ; beqz v1
    assert word(ko, entry) == 0x3C020000 and word(ko, entry + 12) == 0x30630400, "entry shape"
    assert word(ko, entry + 24) == 0x24050040, "skb_pull(skb, 64) shape"
    assert w[5] >> 16 == 0x5462 and w[6] >> 16 == 0x8EA2, "site shape"
    assert w[36] >> 26 == 2, "block does not end in j"
    helper, helper_size = ko.function("check_l2uf_hw_padding")
    length = None
    for a in range(helper, helper + helper_size - 4, 4):   # lw v0,len(a0) ; sltiu v0,v0,0x1a
        if word(ko, a) >> 16 == 0x8C82 and word(ko, a + 4) == 0x2C42001A:
            length = word(ko, a) & 0xFFFF
    assert length, "skb->len not found"
    return {
        "arch": "mips", "site": site, "entry": entry, "exit": (w[36] & 0x3FFFFFF) << 2,
        "layout": {"skb_reg": 21, "data": w[6] & 0xFFFF, "len": length, "prefix": 64},
    }, [("site", entry, site + 0x98)]


def main():
    name, firmware, path = sys.argv[1:4]
    data = open(path, "rb").read()
    ko = Ko(data)
    fixture, chunks = (arm if ko.mach == 40 else mips)(ko)
    out = {"name": name, "firmware": firmware, "driver": "wlan.ko",
           "driver_sha256": hashlib.sha256(data).hexdigest(), "driver_size": len(data),
           "build_id": ko.build_id()}
    out.update(fixture)
    out["chunks"] = [{"what": what, "addr": lo, "hex": ko.text[lo:hi].hex()} for what, lo, hi in chunks]
    out["relocs"] = [r for _, lo, hi in chunks for r in ko.relocs(lo, hi)]
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
