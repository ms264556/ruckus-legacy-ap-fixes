#!/usr/bin/env python3
"""Cut the code a WPA3-SAE pass-through touches out of a vendor MIPS wlan.ko.

Usage: extract.py NAME "FIRMWARE DESCRIPTION" wlan.ko > fixtures/NAME.json

The vendor drivers are not redistributable, so the tests run on these fixtures:
the Authentication dispatch of ieee80211_input(), and where the driver has them
in the 10.1.2 form, ieee80211_parse_rsn(), rsn_cipher(), ieee80211_setup_rsn_ie()
and the 80 bytes of .rodata that hold the RSN suite selectors.  ZoneDirector
9.12.3's driver has the same places in another form (the RSN IE builder is
inlined into ieee80211_add_wpa()), and its fixture also records where that build
keeps the fields the tests set.  With them go their relocations
and the SHA-256 of the driver they came from.  A chunk's `load` is where the
tests map it: one megabyte per ELF section, in the order sections are first used.
"""
import hashlib
import json
import struct
import sys

SEL_TABLE = bytes.fromhex("000fac06000fac05000fac04000fac03000fac02000fac01")
PARSE_SITE = bytes.fromhex("3c0205ac3c0303ac34550f003c0206ac24ac000234530f003c0204ac")
PARSE_SITE_2007 = bytes.fromhex("3c0211ac3c0305ac345e0f003c0206ac3c100fac34590f003c020eac")
PARSE_SITE_9123 = bytes.fromhex("3c0205ac3c0306ac344f0f003c0204ac3c0403ac24ab000234700f00")
AUTH_SITE_9123 = bytes.fromhex("8e0238107c42058010400011000000001460004024020001")


class Ko:
    def __init__(self, data):
        d = self.d = data
        if d[:4] != b"\x7fELF" or d[4] != 1 or d[5] != 2 or struct.unpack_from(">H", d, 18)[0] != 8:
            raise SystemExit("not a big-endian MIPS ELF32 object")
        shoff = struct.unpack_from(">I", d, 0x20)[0]
        entsize, num, strndx = struct.unpack_from(">HHH", d, 0x2E)
        self.sh = [struct.unpack_from(">10I", d, shoff + i * entsize) for i in range(num)]
        strs = self.body(strndx)
        self.names = [self.cstr(strs, s[0]) for s in self.sh]
        symtab = next(i for i, s in enumerate(self.sh) if s[1] == 2)
        self.strtab = self.body(self.sh[symtab][6])
        raw = self.body(symtab)
        self.syms = [struct.unpack_from(">IIIBBH", raw, i * 16) for i in range(len(raw) // 16)]
        self.bases = {}

    @staticmethod
    def cstr(table, off):
        return table[off:table.index(b"\0", off)].decode("latin1")

    def body(self, i):
        s = self.sh[i]
        return self.d[s[4]:s[4] + s[5]] if s[1] != 8 else b""

    def function(self, name):
        for s in self.syms:
            if (s[3] & 0xF) == 2 and self.cstr(self.strtab, s[0]) == name:
                return s[5], s[1], s[2]
        raise SystemExit("no function " + name)

    def base(self, sec):
        """Where the tests map section `sec`."""
        if sec not in self.bases:
            self.bases[sec] = 0x100000 * (len(self.bases) + 1)
        return self.bases[sec]

    def word(self, sec, addr):
        return struct.unpack_from(">I", self.body(sec), addr)[0]

    def relocs(self, sec, lo, hi, mapped):
        """Relocations of [lo, hi) in `sec`.  `S` is the symbol's address in the
        tests' layout when it lies in a section the fixture carries."""
        name = ".rel" + self.names[sec]
        if name not in self.names:
            return []
        raw = self.body(self.names.index(name))
        out = []
        for i in range(len(raw) // 8):
            off, info = struct.unpack_from(">II", raw, i * 8)
            if not lo <= off < hi:
                continue
            sym = self.syms[info >> 8]
            r = {"at": self.base(sec) + off, "type": info & 0xFF,
                 "sym": self.cstr(self.strtab, sym[0]) or self.names[sym[5]]}
            if sym[5] in mapped:
                r["S"] = self.base(sym[5]) + sym[1]
            out.append(r)
        return out


def find_all(hay, needle):
    out, i = [], hay.find(needle)
    while i >= 0:
        out.append(i)
        i = hay.find(needle, i + 1)
    return out


def auth(ko):
    """The Authentication dispatch: from the node flag update before the length
    check to the call that hands the frame to the controller."""
    sec, start, size = ko.function("ieee80211_input")
    w = lambda a: ko.word(sec, a)
    block = None
    for a in range(start, start + size - 20, 4):        # the debug print of the discard
        if (w(a), w(a + 4), w(a + 8), w(a + 16)) == (0x7C420580, 0x50400019, 0x8E0201CC, 0x24020001) \
                and w(a + 12) & 0xFC1FFFFF == 0x54000004:
            assert block is None, "two discard blocks"
            block = a
    assert block is not None, "no discard block"
    alg_reg = (w(block + 12) >> 21) & 31
    assert w(block + 0x6C) == 0x24420001 and w(block + 0x70) >> 26 == 2 and w(block + 0x74) == 0xAE0201CC, "drop tail"
    drop = (w(block + 0x70) & 0x3FFFFFF) << 2
    forward = block + 0x78
    assert w(forward) == 0x30423FFF and w(forward + 4) >> 16 == 0x1040, "forward label"
    call = forward + 8 + 4 * (w(forward + 4) & 0xFFFF)
    assert w(call) == 0x24420000 and w(call + 4) == 0x0040F809 and w(call + 8) & 0xFC1FFFFF == 0x00002021, "forward call"
    skb_reg = (w(call + 8) >> 21) & 31
    short = next(a for a in range(block, block - 0x400, -4) if w(a) == 0x2C82001E)   # sltiu v0,a0,0x1e
    entry = next(a for a in range(short, short - 0x24, -4) if w(a) & 0xFC1FFFFF == 0x8C020040)  # lw v0,0x40(ni)
    ni_reg = (w(entry) >> 21) & 31
    lens = [w(a) & 0xFFFF for a in range(entry, short, 4) if w(a) >> 16 == (0x8C04 | skb_reg << 5)]
    datas = [w(a) & 0xFFFF for a in range(entry, short + 16, 4) if w(a) >> 16 == (0x8C03 | skb_reg << 5)]
    assert len(lens) == 1 and len(datas) == 1, "skb->len / skb->data loads"
    sae = any(w(a) == 0x24020003 for a in range(short, block, 4))                    # li v0,3
    return sec, entry, call + 0x14, {
        "entry": ko.base(sec) + entry, "block": ko.base(sec) + block, "drop": ko.base(sec) + drop,
        "forward": ko.base(sec) + forward, "handles_sae": sae,
        "ni_reg": ni_reg, "skb_reg": skb_reg, "alg_reg": alg_reg, "skb_len": lens[0], "skb_data": datas[0],
    }


def auth_9123(ko):
    """The same dispatch in 9.12.3's driver: the algorithm is in v1, the node in
    s3, the skb in s4 and the vap in s2; the call that hands the frame up takes
    (vap, skb, a2), and a dropped frame is counted and then freed."""
    sec, start, size = ko.function("ieee80211_input")
    w = lambda a: ko.word(sec, a)
    hits = find_all(ko.body(sec)[start:start + size], AUTH_SITE_9123)
    assert len(hits) == 1, "discard block"
    block = start + hits[0]
    entry = next(a for a in range(block, block - 0x200, -4)          # lw v1,0x3c(s3); andi v0,v1,0x20
                 if w(a) == 0x8E63003C and w(a + 4) == 0x30620020)
    short = next(a for a in range(block, block - 0x200, -4) if w(a) == 0x2C62001E)   # sltiu v0,v1,0x1e
    assert w(short - 0xC) == 0x8E830054 and w(short - 4) == 0x8E8400A0, "skb->len / skb->data loads"
    forward = next(a for a in range(block, block - 0x200, -4)        # lhu v0,0x42(s3); andi v0,0x3fff
                   if w(a) == 0x30423FFF and w(a - 4) == 0x96620042)
    call = next(a for a in range(forward, block, 4) if w(a) == 0x0060F809 and w(a + 4) == 0x02802821)
    assert forward < entry < block, "layout"
    assert w(block + 0x50) == 0x8E02387C and w(block + 0x5C) == 0xAE02387C, "drop counter"
    free = next(a for a in range(start, entry, 4)                    # beqz s4; lw; then the free loop
                if w(a) >> 16 == 0x1280 and w(a + 8) >> 16 == 0x3C02 and w(a + 16) == 0x8E900000) + 8
    return sec, forward - 4, block + 0x140, {
        "entry": ko.base(sec) + entry, "block": ko.base(sec) + block, "drop": ko.base(sec) + free,
        "forward": ko.base(sec) + forward, "handles_sae": False,
        "ni_reg": 19, "skb_reg": 20, "alg_reg": 3, "vap_reg": 18, "skb_len": 0x54, "skb_data": 0xA0,
        "debug": 0x3810, "counter": 0x387C, "associd": 0x42,
    }


def main():
    name, firmware, path = sys.argv[1:4]
    data = open(path, "rb").read()
    ko = Ko(data)
    isec, istart, isize = ko.function("ieee80211_input")
    is_9123 = len(find_all(ko.body(isec)[istart:istart + isize], AUTH_SITE_9123)) == 1
    sec, lo, hi, layout = auth_9123(ko) if is_9123 else auth(ko)
    site = PARSE_SITE_9123 if is_9123 else PARSE_SITE
    builder = "ieee80211_add_wpa" if is_9123 else "ieee80211_setup_rsn_ie"
    parts = [("auth", sec, lo, hi)]
    rodata = ko.names.index(".rodata")
    tables = find_all(ko.body(rodata), SEL_TABLE)
    psec, pstart, psize = ko.function("ieee80211_parse_rsn")
    pbody = ko.body(psec)[pstart:pstart + psize]
    if len(tables) == 1 and any(len(find_all(pbody, s)) == 1 for s in ((PARSE_SITE_9123,) if is_9123 else (PARSE_SITE, PARSE_SITE_2007))):
        for fn in ("ieee80211_parse_rsn", "rsn_cipher", builder):
            s, a, n = ko.function(fn)
            parts.append((fn, s, a, a + n))
            layout[fn] = ko.base(s) + a
        parts.append(("rsn selectors", rodata, tables[0] - 16, tables[0] + 68))
    mapped = {p[1] for p in parts}
    out = {"name": name, "firmware": firmware, "driver": "wlan.ko",
           "driver_sha256": hashlib.sha256(data).hexdigest(), "driver_size": len(data), "arch": "mips"}
    out.update(layout)
    out["chunks"] = [{"what": what, "section": ko.names[s], "addr": a, "load": ko.base(s) + a,
                      "hex": ko.body(s)[a:b].hex()} for what, s, a, b in parts]
    out["relocs"] = [r for _, s, a, b in parts for r in ko.relocs(s, a, b, mapped)]
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
