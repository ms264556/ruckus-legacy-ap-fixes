#!/usr/bin/env python3
"""802.11r for WPA3 (ft-sae): the driver's RSN element builder and parser with the
module's words and the module's own routines, run under Unicorn.

Without key management bit 0x800 everything must be as with the seven WPA3 words
alone; with it the element gains 00-0F-AC:09 behind :08, and a client that asks for
:09 is taken with key management index 4, which the driver wants of a request with a
mobility domain.
"""
import struct
import unittest

from unicorn import mips_const as M

import rules
import test_sae_rsn as rsn
from test_sae_rsn import Emu, ParseEmu, chunk, fixtures, rsn_ie

CODE = 0x67B69A5C                    # Unicorn has no KSEG0, where the AP puts a small module; the low half reads as negative
BUILT = rules.ft_code()
SAE, FT_SAE = b"\x00\x0f\xac\x08", b"\x00\x0f\xac\x09"
KEPT = [M.UC_MIPS_REG_0 + r for r in (*range(16, 24), 29, 30)]       # what a function gives back unchanged


def with_ft(emu):
    """Writes the module's FT/SAE sites and (for 10.1.2/9.12.3) routines into the machine."""
    fx, uc = emu.fx, emu.uc
    if "200.7" in fx["name"]:
        emu.rodata_ft_rule = rules.FT_2007[0][0]
        for rule, _ in rules.FT_2007[1:]:
            places = [(c, rule.find(bytes.fromhex(c["hex"]))) for c in fx["chunks"] if c["what"] != "rsn selectors"]
            (c, at), = [(c, i) for c, i in places if i is not None]
            for off, _, word in rules.ft_words(rule, None):
                uc.mem_write(c["load"] + at + off, struct.pack(">I", word))
        return emu
    code, names = BUILT
    uc.mem_map(CODE & ~0xFFF, 0x2000)
    uc.mem_write(CODE, code)
    emu.own = range(CODE, CODE + len(code))
    for rule, name in (rules.FT_9123 if "9.12.3" in fx["name"] else rules.FT_1012):
        places = [(c, rule.find(bytes.fromhex(c["hex"]))) for c in fx["chunks"]]
        (c, at), = [(c, i) for c, i in places if i is not None]
        for off, _, word in rules.ft_words(rule, CODE + names[name]):
            uc.mem_write(c["load"] + at + off, struct.pack(">I", word))
    return emu


class FtEmuMixin:
    def run(self, entry, regs, patched, rodata_override=None, guard=False):
        rule = getattr(self, "rodata_ft_rule", None)
        if rule is not None and rodata_override is None:
            _, rb = rsn.rodata_bytes(self.fx, patched)
            buf = bytearray(rb)
            at = rule.find(bytes(buf))
            assert at is not None
            for off, _, word in rules.ft_words(rule, None):
                struct.pack_into(">I", buf, at + off, word)
            rodata_override = bytes(buf)
        return super().run(entry, regs, patched, rodata_override=rodata_override, guard=guard)


@unittest.skipUnless(BUILT, "no mips-linux-gnu-as")
class FtSae(unittest.TestCase):
    def beacon(self, fx, keys, caps, ft):
        made = []
        real = rsn.Emu
        rsn.Emu = type("E", (FtEmuMixin, real), {"__init__": lambda s, f: (real.__init__(s, f), ft and with_ft(s), made.append(s))[0]})
        for k in ("SCRATCH", "STUB"):
            setattr(rsn.Emu, k, getattr(real, k))
        try:
            ie = rsn.StageB().build_ie(fx, keys, caps, patched=True)
        finally:
            rsn.Emu = real
        return ie, [made[0].uc.reg_read(r) for r in KEPT]

    def parse(self, fx, ie, allowed, ft):
        """The parser's answer, all it stored, and the registers it must give back."""
        made = []
        real = rsn.ParseEmu
        rsn.ParseEmu = type("P", (FtEmuMixin, real), {"__init__": lambda s, f: (real.__init__(s, f), ft and with_ft(s), made.append(s))[0]})
        try:
            v1, akm, fault = rsn.StageC().parse(fx, ie, allowed, patched=True, guard=False)
        finally:
            rsn.ParseEmu = real
        uc = made[0].uc
        return v1, akm, bytes(uc.mem_read(Emu.SCRATCH + 0x2000, 20)), [uc.reg_read(r) for r in KEPT]

    def test_the_element_is_the_same_without_the_bit(self):
        bits = (0x2, 0x4, 0x8, 0x10, 0x80, 0x100)
        for fx in fixtures():
            for n in range(64):
                keys = sum(b for i, b in enumerate(bits) if n >> i & 1)
                for caps in (0, 0x80, 0xC0):
                    self.assertEqual(self.beacon(fx, keys, caps, True), self.beacon(fx, keys, caps, False),
                                     "%s 0x%x 0x%x" % (fx["name"], keys, caps))

    def test_the_element_names_ft_sae(self):
        for fx in fixtures():
            ft_bit = 0x400 if "200.7" in fx["name"] else 0x800
            for keys, last in ((0x100 | ft_bit, "08 09"), (0x114 | ft_bit, "02 04 08 09"), (0x104 | ft_bit, "02 08 09"), (0x100, "08")):
                ie, kept = self.beacon(fx, keys, 0xC0, True)
                akms = [bytes((0, 15, 0xAC, int(x, 16))) for x in last.split()]
                want = b"\x01\x00" + ie[4:8] + b"\x01\x00\x00\x0f\xac\x04" + bytes((len(akms), 0)) + b"".join(akms) \
                    + b"\xc0\x00\x00\x00\x00\x0f\xac\x06"
                self.assertEqual(ie, bytes((0x30, len(want))) + want, "%s 0x%x: %s" % (fx["name"], keys, ie.hex()))
                self.assertEqual(kept, self.beacon(fx, keys & ~ft_bit, 0xC0, False)[1], fx["name"])

    def test_the_parser_is_the_same_without_the_bit(self):
        suites = [bytes((0, 15, 0xAC, n)) for n in range(20)] + [bytes.fromhex(x) for x in ("0050f202", "506f9a02", "ffffffff")]
        lists = [[s] for s in suites] + [[a, b] for a in suites[1:10] for b in suites[1:10]]
        for fx in fixtures():
            ft_bit = 0x400 if "200.7" in fx["name"] else 0x800
            for allowed in (0x4, 0x14, 0x100, 0x104, 0x114, 0x88, 0xA, 0x7FE & ~ft_bit):
                for akms in lists if allowed in (0x100, 0x114) else lists[:23]:
                    ie = rsn_ie(akms, caps=0xC0)
                    self.assertEqual(self.parse(fx, ie, allowed, True), self.parse(fx, ie, allowed, False),
                                     "%s 0x%x %s" % (fx["name"], allowed, [a.hex() for a in akms]))

    def test_a_client_with_ft_sae(self):
        psk, ft_psk = b"\x00\x0f\xac\x02", b"\x00\x0f\xac\x04"
        for fx in fixtures():
            ft_bit = 0x400 if "200.7" in fx["name"] else 0x800
            for allowed, akms, want in (
                    (0x100 | ft_bit, [FT_SAE], (0, 4)), (0x100 | ft_bit, [SAE], (0, 6)), (0x114 | ft_bit, [FT_SAE], (0, 4)), (0x114 | ft_bit, [SAE], (0, 6)),
                    (0x114 | ft_bit, [psk], (0, 2)), (0x114 | ft_bit, [ft_psk], (0, 4)), (0x100 | ft_bit, [b"\x00\x0f\xac\x18", FT_SAE], (0, 4)),
                    (0x100, [FT_SAE], (13,)), (0x114, [FT_SAE], (13,)), (0x100 | ft_bit, [psk], (13,)), (0x100 | ft_bit, [ft_psk], (13,)),
                    (0x100 | ft_bit, [b"\x00\x0f\xac\x06"], (13,))):
                got = self.parse(fx, rsn_ie(akms, caps=0xC0), allowed, True)
                self.assertEqual(got[:len(want)], want, "%s 0x%x %s" % (fx["name"], allowed, akms[-1].hex()))


if __name__ == "__main__":
    unittest.main()
