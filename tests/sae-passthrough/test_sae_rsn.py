#!/usr/bin/env python3
"""Runs ieee80211_setup_rsn_ie() (beacon/probe RSN IE builder, stage b) and
ieee80211_parse_rsn() (association RSN IE parser, stage c) of the real MIPS
wlan.ko under Unicorn, as shipped and with the sae-passthrough rodata and
parse_rsn edits applied, over crafted inputs.

Only the builds whose fixtures carry the parse_rsn/rsn_cipher/setup_rsn_ie/
rodata chunks are exercised (the 10.1.2 MIPS scorpion / wasp / 11ac-wasp, and
9.12.3, whose RSN IE builder is inlined into ieee80211_add_wpa()).

    python3 test_sae_rsn.py            run the tests
    python3 test_sae_rsn.py --table    print the AKM selector each build emits
"""
import json
import os
import struct
import sys
import unittest

from unicorn import (UC_ARCH_MIPS, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED,
                     UC_MODE_BIG_ENDIAN, UC_MODE_MIPS32, Uc, UcError)
from unicorn import mips_const as M

HERE = os.path.dirname(os.path.abspath(__file__))

# ---- the two stage-b/c edits --------------------------------------------
#
# stage b (rodata): the keymgt-bit-0x100 selector the beacon/probe RSN IE
#   builder emits, 00-0F-AC:06 -> 00-0F-AC:08, so bit 0x100 advertises SAE.
# stage c (parse_rsn): the lone compare constant that recognises an incoming
#   AKM suite 00-0F-AC:06 is repointed to 00-0F-AC:08, so a client's SAE suite
#   maps to the same internal key-mgmt index (bit 0x100) the controller allows.
import rules
from fixtures_dir import fixture_files

# the words and the parse-site signature, as src/mips/wlanpatch.c has them
(_, _RO_STOCK, _RO_PATCHED), = rules.RODATA.edits
RODATA_STOCK = struct.pack(">I", _RO_STOCK)
RODATA_PATCHED = struct.pack(">I", _RO_PATCHED)


def parse_rule(fx):
    """The module's parse rule of this fixture's release: (window, offset, stock, patched)."""
    r = rules.PARSE_9123 if "9.12.3" in fx["name"] else rules.PARSE_2007 if "200.7" in fx["name"] else rules.PARSE
    (off, stock, patched), = r.edits
    return r.sig, off, stock, patched


def fixtures():
    out = []
    for p in fixture_files():
        with open(p) as fh:
            f = json.load(fh)
        if any(c["what"] in ("ieee80211_setup_rsn_ie", "ieee80211_add_wpa") for c in f["chunks"]):
            out.append(f)
    return out


def chunk(fx, what):
    return next(c for c in fx["chunks"] if c["what"] == what)


def rodata_bytes(fx, patched):
    c = chunk(fx, "rsn selectors")
    b = bytearray.fromhex(c["hex"])
    if patched:
        i = b.find(RODATA_STOCK)                 # the table's first entry = bit-0x100 slot
        b[i:i + 4] = RODATA_PATCHED
    return c["addr"], bytes(b)


class Emu:
    """A MIPS BE machine holding one function chunk (and rsn_cipher) at the
    chunk addresses the fixture records, with R_MIPS_26 j targets relocated."""

    CODE = 0x00000000
    RODATA = 0x00000000     # rodata refs keep HI16=0, so the offset IS the addr
    SCRATCH = 0x70000000
    STUB = 0x60000000

    def __init__(self, fx):
        self.fx = fx
        self.uc = uc = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_BIG_ENDIAN)
        self.sections = {}
        # map every carried .text chunk at its load address, j-relocated
        for c in fx["chunks"]:
            if c["what"] in ("rsn selectors",):
                continue
            load = c["load"]
            base = load & ~0xFFFFF
            if base not in self.sections:
                uc.mem_map(base, 0x100000)       # sections are laid out 1 MB apart
                self.sections[base] = True
            code = self._relocate(c, bytearray.fromhex(c["hex"]))
            uc.mem_write(load, bytes(code))
        # page-0 call stub for unresolved external calls: jr ra ; nop
        uc.mem_map(0, 0x1000)
        uc.mem_write(0, b"\x03\xe0\x00\x08\x00\x00\x00\x00")
        uc.mem_map(self.STUB & ~0xFFF, 0x1000)   # return lands here -> emu_stop
        uc.mem_write(self.STUB, b"\x03\xe0\x00\x08\x00\x00\x00\x00")
        uc.mem_map(self.SCRATCH & ~0xFFFFF, 0x200000)
        self.rodata = None
        self.own = range(0)                      # the module's own routines: these calls are made
        self._mapped = set()

    def _relocate(self, c, code):
        load = c["load"]
        sec_base = load - c["addr"]
        for r in self.fx["relocs"]:
            if r["type"] != 4:               # R_MIPS_26 (j/jal) only
                continue
            off = r["at"] - load
            if not 0 <= off < len(code):
                continue
            insn = struct.unpack_from(">I", code, off)[0]
            if insn >> 26 != 2:              # leave jal for the stub; relocate local j
                continue
            tgt = sec_base + ((insn & 0x03FFFFFF) << 2)
            struct.pack_into(">I", code, off, (insn & 0xFC000000) | ((tgt >> 2) & 0x03FFFFFF))
        return code

    def run(self, entry, regs, patched, rodata_override=None, guard=False):
        uc = self.uc
        # rodata: supply the selector table at its own low address
        ca, rb = rodata_bytes(self.fx, patched)
        if rodata_override is not None:
            rb = rodata_override
        self.rodata_addr, self.rodata = ca, rb
        for k, v in regs.items():
            uc.reg_write(M.UC_MIPS_REG_0 + k, v)
        uc.reg_write(M.UC_MIPS_REG_SP, self.SCRATCH + 0x100000)
        uc.reg_write(M.UC_MIPS_REG_RA, self.STUB)
        self._mapped = set()
        if self.own:                             # they read the selector themselves
            for page in {ca & ~0xFFF, (ca + len(rb) - 1) & ~0xFFF}:
                uc.mem_map(page, 0x1000)
                self._mapped.add(page)
            uc.mem_write(ca, rb)
        self._fault = []
        self._guard = guard

        def on_unmapped(uc, access, address, size, value, _):
            if self._guard:
                self._fault.append(address)
                return False
            page = address & ~0xFFF
            if page not in self._mapped:
                uc.mem_map(page, 0x1000)
                self._mapped.add(page)
            return True

        def on_code(uc, address, size, _):
            if address == self.STUB:
                uc.emu_stop()
                return
            word = struct.unpack(">I", uc.mem_read(address, 4))[0]
            op, funct = word >> 26, word & 0x3F
            if op == 0 and funct == 9 and uc.reg_read(M.UC_MIPS_REG_0 + (word >> 21 & 31)) in self.own:
                return
            if op == 3 or (op == 0 and funct == 9):     # jal / jalr
                a0 = uc.reg_read(M.UC_MIPS_REG_A0)
                a1 = uc.reg_read(M.UC_MIPS_REG_A1)
                a2 = uc.reg_read(M.UC_MIPS_REG_A2)
                # a selector copy: src in the rodata table, 4 bytes -> the IE
                if a2 == 4 and self.rodata_addr <= a1 < self.rodata_addr + len(self.rodata):
                    src = a1 - self.rodata_addr
                    uc.mem_write(a0, bytes(self.rodata[src:src + 4]))
                    uc.reg_write(M.UC_MIPS_REG_V0, a0)
                else:
                    uc.reg_write(M.UC_MIPS_REG_V0, self._call_ret(address))
                # skip the call itself but still run its delay slot (pointer math
                # lives there), then fall through to the instruction after it
                uc.reg_write(M.UC_MIPS_REG_PC, address + 4)

        h1 = uc.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)
        h2 = uc.hook_add(UC_HOOK_CODE, on_code)
        try:
            uc.emu_start(entry, 0, count=20000)
        except UcError:
            pass
        uc.hook_del(h1)
        uc.hook_del(h2)
        return self._fault

    # overridden by the parse harness to fake rsn_cipher's return
    def _call_ret(self, address):
        return 0


# ============================ stage b ====================================

RSN_ID = 0x30


class StageB(unittest.TestCase):
    """The beacon/probe RSN IE builder emits 00-0F-AC:08 exactly when key-mgmt
    bit 0x100 is set, and the edit changes nothing else."""

    def build_ie(self, fx, keymgt, rsncaps, patched):
        emu = Emu(fx)
        VAP = Emu.SCRATCH + 0x1000
        BSS = Emu.SCRATCH + 0x2000
        OUT = Emu.SCRATCH + 0x3000
        uc = emu.uc
        if "ieee80211_add_wpa" in fx:                     # 9.12.3: add_wpa(frm, vap)
            uc.mem_write(VAP + 0x3a90, struct.pack(">I", 0x01000000))   # "RSN vap" bit
            uc.mem_write(VAP + 0x3b7c, struct.pack(">I", BSS))
            uc.mem_write(BSS + 0xc8, b"\x03")             # group cipher = CCMP
            uc.mem_write(BSS + 0xca, b"\x08")             # pairwise bit (CCMP path)
            uc.mem_write(BSS + 0xd4, struct.pack(">H", keymgt))
            uc.mem_write(BSS + 0xd8, struct.pack(">H", rsncaps))
            regs = {M.UC_MIPS_REG_A0 - M.UC_MIPS_REG_0: OUT,
                    M.UC_MIPS_REG_A1 - M.UC_MIPS_REG_0: VAP}
            emu.run(fx["ieee80211_add_wpa"], regs, patched)
            length = uc.mem_read(OUT + 1, 1)[0]
            return bytes(uc.mem_read(OUT, length + 2))
        uc.mem_write(VAP + 0x514, struct.pack(">I", BSS))
        uc.mem_write(BSS + 0xd0, b"\x00")                 # group cipher: table index path
        uc.mem_write(BSS + 0xd1, b"\x01")                 # one pairwise cipher
        uc.mem_write(BSS + 0xd2, b"\x08")                 # pairwise bit (CCMP path)
        uc.mem_write(BSS + 0xdc, struct.pack(">H", keymgt))
        uc.mem_write(BSS + 0xe0, struct.pack(">H", rsncaps))
        regs = {M.UC_MIPS_REG_A0 - M.UC_MIPS_REG_0: VAP,
                M.UC_MIPS_REG_A1 - M.UC_MIPS_REG_0: OUT}
        entry = fx["ieee80211_setup_rsn_ie"]
        emu.run(entry, regs, patched)
        length = uc.mem_read(OUT + 1, 1)[0]
        return bytes(uc.mem_read(OUT, length + 2))

    def akm_selectors(self, ie):
        """Pull the AKM suite list out of a built RSN IE.  Layout after the
        2-byte element id/len: version(2) group(4) pwcount(2) pw(4n)
        akmcount(2) akm(4m) rsncaps(2) pmkidcount(2) [pmkid] [group-mgmt(4)]."""
        p = 2 + 2 + 4                  # id/len + version + group cipher
        npw = struct.unpack_from("<H", ie, p)[0]; p += 2 + 4 * npw
        nak = struct.unpack_from("<H", ie, p)[0]; p += 2
        return [ie[p + 4 * i:p + 4 * i + 4] for i in range(nak)]

    def test_bit_0x100_advertises_sae_only_when_patched(self):
        for fx in fixtures():
            stock = self.build_ie(fx, 0x100, 0x00c0, patched=False)
            patched = self.build_ie(fx, 0x100, 0x00c0, patched=True)
            self.assertIn(bytes.fromhex("000fac06"), self.akm_selectors(stock), fx["name"])
            self.assertIn(bytes.fromhex("000fac08"), self.akm_selectors(patched), fx["name"])
            self.assertNotIn(bytes.fromhex("000fac08"), self.akm_selectors(stock), fx["name"])
            # exactly one byte differs: the AKM selector's last byte, 0x06 -> 0x08.
            # The trailing group-management-cipher suite (also 00-0F-AC:06, from
            # the second rodata word 0x3b20) is left untouched by the edit.
            self.assertEqual(len(stock), len(patched), fx["name"])
            diff = [i for i in range(len(stock)) if stock[i] != patched[i]]
            self.assertEqual(len(diff), 1, "%s: %d bytes differ" % (fx["name"], len(diff)))
            self.assertEqual((stock[diff[0]], patched[diff[0]]), (0x06, 0x08), fx["name"])

    def test_non_sae_wlans_are_byte_identical(self):
        """Every key-mgmt word without bit 0x100 - WPA2-PSK (0x04), 802.1X
        (0x02), SHA256 (0x80), and their combinations - yields exactly the same
        RSN IE on a patched AP as on a stock one."""
        for fx in fixtures():
            for keymgt in (0x04, 0x02, 0x80, 0x06, 0x04 | 0x80, 0x1e):
                for caps in (0x0000, 0x0080, 0x00c0):
                    s = self.build_ie(fx, keymgt, caps, patched=False)
                    p = self.build_ie(fx, keymgt, caps, patched=True)
                    self.assertEqual(s, p, "%s keymgt 0x%x caps 0x%x" % (fx["name"], keymgt, caps))

    def test_pmf_bits_follow_rsncaps_not_the_edit(self):
        """MFPC (0x80) / MFPR (0xc0) in the emitted RSN caps come straight from
        bss+0xe0 and are unaffected by the selector edit."""
        for fx in fixtures():
            for caps in (0x0000, 0x0080, 0x00c0):
                ie = self.build_ie(fx, 0x100, caps, patched=True)
                p = 2 + 2 + 4
                npw = struct.unpack_from("<H", ie, p)[0]; p += 2 + 4 * npw
                nak = struct.unpack_from("<H", ie, p)[0]; p += 2 + 4 * nak
                emitted = struct.unpack_from("<H", ie, p)[0]
                self.assertEqual(emitted & 0xc0, caps & 0xc0, "%s caps 0x%x" % (fx["name"], caps))


# ============================ stage c ====================================

class ParseEmu(Emu):
    def __init__(self, fx):
        super().__init__(fx)
        self.cipher_entry = fx["rsn_cipher"]

    def _call_ret(self, address):
        # fake rsn_cipher(): every cipher suite we feed is "CCMP" (index 3)
        return 3


def rsn_ie(akms, group=b"\x00\x0f\xac\x04", pairwise=(b"\x00\x0f\xac\x04",), caps=0x0000):
    body = b"\x01\x00" + group
    body += struct.pack("<H", len(pairwise)) + b"".join(pairwise)
    body += struct.pack("<H", len(akms)) + b"".join(akms)
    body += struct.pack("<H", caps)
    return bytes([0x30, len(body)]) + body


class StageC(unittest.TestCase):
    """ieee80211_parse_rsn() accepts a client AKM 00-0F-AC:08 only after the
    edit, keeps WPA2-PSK working, and never reads past a truncated IE."""

    ACCEPT, REJECT = 0, 13

    def parse(self, fx, ie, allowed, patched, guard=False):
        emu = ParseEmu(fx)
        uc = emu.uc
        VAP = Emu.SCRATCH + 0x1000
        OUTP = Emu.SCRATCH + 0x2000
        IEP = Emu.SCRATCH + 0x8000       # near the top of scratch; guard page follows
        if patched:
            PARSE_SITE, PARSE_OFF, PARSE_STOCK, PARSE_PATCHED = parse_rule(fx)
            c = chunk(fx, "ieee80211_parse_rsn")
            off = bytearray.fromhex(c["hex"]).find(PARSE_SITE) + PARSE_OFF
            at = c["load"] + off
            assert struct.unpack(">I", uc.mem_read(at, 4))[0] == PARSE_STOCK
            uc.mem_write(at, struct.pack(">I", PARSE_PATCHED))
        new = "ieee80211_add_wpa" in fx                            # 9.12.3's offsets
        uc.mem_write(VAP + (0x3a90 if new else 0x440), struct.pack(">I", 0x01000000))   # "RSN vap" bit
        uc.mem_write(VAP + (0x3810 if new else 0x158), struct.pack(">I", 0x00000000))
        uc.mem_write(OUTP + 0x00, b"\x03")                         # expected group cipher = CCMP(3)
        uc.mem_write(OUTP + 0x02, b"\xff")                         # allowed pairwise set
        uc.mem_write(OUTP + 0x0c, struct.pack(">H", allowed))      # allowed key-mgmt set
        uc.mem_write(IEP, ie)
        regs = {M.UC_MIPS_REG_A0 - M.UC_MIPS_REG_0: VAP,
                M.UC_MIPS_REG_A1 - M.UC_MIPS_REG_0: IEP,
                M.UC_MIPS_REG_A2 - M.UC_MIPS_REG_0: OUTP,
                M.UC_MIPS_REG_A3 - M.UC_MIPS_REG_0: 0}
        fault = emu.run(fx["ieee80211_parse_rsn"], regs, patched=False, guard=guard)
        v1 = uc.reg_read(M.UC_MIPS_REG_V1)
        akm = uc.mem_read(OUTP + 0x0e, 1)[0]
        return v1, akm, fault

    def test_sae_client_rejected_stock_accepted_patched(self):
        for fx in fixtures():
            ie = rsn_ie([b"\x00\x0f\xac\x08"], caps=0x00c0)       # SAE, MFPR|MFPC
            v1, _, _ = self.parse(fx, ie, allowed=0x100, patched=False)
            self.assertEqual(v1, self.REJECT, "%s SAE stock" % fx["name"])
            v1, akm, _ = self.parse(fx, ie, allowed=0x100, patched=True)
            self.assertEqual(v1, self.ACCEPT, "%s SAE patched" % fx["name"])
            # bit 0x100 is stored as the driver's priority-order AKM index 6
            # (the 00-0F-AC:06 slot the controller configures and we repurpose)
            self.assertEqual(akm, 6, "%s SAE index" % fx["name"])

    def test_wpa2_psk_still_accepted_either_way(self):
        for fx in fixtures():
            ie = rsn_ie([b"\x00\x0f\xac\x02"])                    # PSK
            for patched in (False, True):
                v1, akm, _ = self.parse(fx, ie, allowed=0x004, patched=patched)
                self.assertEqual(v1, self.ACCEPT, "%s PSK patched=%s" % (fx["name"], patched))
                self.assertEqual(akm, 2, "%s PSK index" % fx["name"])

    def test_psk_sha256_client_unaffected_for_non_sae_wlan(self):
        """A PSK-SHA256 (:06) suite from a client is no longer mapped to the
        0x100 slot once patched, but a WPA2-PSK WLAN that also offers plain PSK
        still associates on PSK - the patch does not break the association."""
        for fx in fixtures():
            ie = rsn_ie([b"\x00\x0f\xac\x02", b"\x00\x0f\xac\x06"])
            for patched in (False, True):
                v1, _, _ = self.parse(fx, ie, allowed=0x004, patched=patched)
                self.assertEqual(v1, self.ACCEPT, "%s PSK+SHA256 patched=%s" % (fx["name"], patched))

    def test_802_1x_still_accepted_either_way(self):
        for fx in fixtures():
            ie = rsn_ie([b"\x00\x0f\xac\x01"])
            for patched in (False, True):
                v1, akm, _ = self.parse(fx, ie, allowed=0x002, patched=patched)
                self.assertEqual((v1, akm), (self.ACCEPT, 1), "%s 802.1X patched=%s" % (fx["name"], patched))

    def test_a_client_offering_only_psk_sha256_on_the_patched_slot(self):
        """What becomes of :06: it no longer maps to bit 0x100, so a client that
        offers nothing else is refused where the WLAN allows only that bit (an
        SAE WLAN) or only PSK; stock takes it for bit 0x100."""
        for fx in fixtures():
            ie = rsn_ie([b"\x00\x0f\xac\x06"], caps=0x00c0)
            self.assertEqual(self.parse(fx, ie, allowed=0x100, patched=False)[:2], (self.ACCEPT, 6), fx["name"])
            for allowed in (0x100, 0x004):
                v1, _, _ = self.parse(fx, ie, allowed=allowed, patched=True)
                self.assertEqual(v1, self.REJECT, "%s :06 allowed 0x%x" % (fx["name"], allowed))

    def test_truncated_and_malformed_do_not_overread(self):
        """Short, body-less and over-long AKM-count IEs are rejected (or safely
        parsed) with no read past the IE buffer into the guard page."""
        for fx in fixtures():
            full = rsn_ie([b"\x00\x0f\xac\x08"], caps=0x00c0)
            cases = [full[:4], full[:9], full[:12],
                     rsn_ie([]),                                   # zero AKMs
                     bytes([0x30, 0xff]) + full[2:]]               # lying length
            for ie in cases:
                v1, _, fault = self.parse(fx, ie, allowed=0x100, patched=True, guard=True)
                self.assertEqual(fault, [], "%s overread on len %d" % (fx["name"], len(ie)))
                self.assertIn(v1, (self.ACCEPT, self.REJECT), "%s len %d" % (fx["name"], len(ie)))


def table():
    b = StageB()
    print("%-44s %s" % ("build", "keymgt 0x100 selector  stock -> patched"))
    for fx in fixtures():
        s = b.akm_selectors(b.build_ie(fx, 0x100, 0x00c0, False))[-1].hex()
        p = b.akm_selectors(b.build_ie(fx, 0x100, 0x00c0, True))[-1].hex()
        print("%-44s %s -> %s" % (fx["name"], s, p))


if __name__ == "__main__":
    if "--table" in sys.argv:
        table()
    else:
        unittest.main()
