#!/usr/bin/env python3
"""Runs the vendor receive code around the mesh-vlan-rx site on crafted frames.

Each fixture (see extract.py) holds the real instructions of ieee80211_input()
that decide whether a received 802.1Q frame loses two bytes after its VLAN tag.
Unicorn executes them on an sk_buff built here, with memmove() and skb_pull()
supplied, up to the point the frame is handed on, and the frame is compared with
what was sent.  Three versions of the code are run: as shipped by the vendor,
with the rules of src/<arch>/wlanpatch.c applied, and (ARM) with the branch
rewrite this repository applied before it was found to be wrong.

    python3 test_mesh_vlan_rx.py            run the tests
    python3 test_mesh_vlan_rx.py --table    print what each version delivers
"""
import glob
import json
import os
import re
import struct
import sys
import unittest

from unicorn import (UC_ARCH_ARM, UC_ARCH_MIPS, UC_HOOK_CODE, UC_MODE_ARM,
                     UC_MODE_BIG_ENDIAN, UC_MODE_MIPS32, Uc)
from unicorn import arm_const as A
from unicorn import mips_const as M

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.environ.get("WLANPATCH_SRC", os.path.join(HERE, "..", "..", "src"))

TEXT, STUBS, SKB, VAP, BUF, STACK = 0x100000, 0x400000, 0x500000, 0x510000, 0x520000, 0x600000
DST, SRC_MAC = bytes.fromhex("ffffffffffff"), bytes.fromhex("021122334455")
TCI = bytes.fromhex("0064")                                  # VLAN 100
PAYLOAD = {
    "ipv4": bytes.fromhex("0800") + bytes.fromhex("4500002800010000401166c10a0000010a000002") + bytes(20),
    "arp": bytes.fromhex("0806") + bytes.fromhex("0001080006040001021122334455c0a80001000000000000c0a80002"),
    "ipv6": bytes.fromhex("86dd") + bytes.fromhex("6000000000083aff") + bytes(40),
    "eapol": bytes.fromhex("888e") + bytes.fromhex("0203005f02008a0010") + bytes(40),
    # Layer 2 update: 802.3 length, then the XID the driver looks for (00 00 f5).
    "l2uf": bytes.fromhex("0006") + bytes.fromhex("0000f5818000") + bytes(40),
}


def frame(kind, tagged=False, padded=False):
    """An Ethernet frame; `padded` puts the two radio padding bytes after the tag."""
    if not tagged:
        return DST + SRC_MAC + PAYLOAD[kind]
    return DST + SRC_MAC + b"\x81\x00" + TCI + (b"\0\0" if padded else b"") + PAYLOAD[kind]


def fixtures(arch=None):
    out = []
    for p in sorted(glob.glob(os.path.join(HERE, "fixtures", "*.json"))):
        with open(p) as fh:
            out.append(json.load(fh))
    return [f for f in out if arch in (None, f["arch"])]


# ---- the rules of src/<arch>/wlanpatch.c, applied as patch_engine.h does ----

def source_rules(arch):
    with open(os.path.join(SRC, arch, "wlanpatch.c")) as fh:
        text = fh.read()
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    arrays = {m.group(1): bytes(int(x, 0) for x in re.findall(r"0x[0-9a-fA-F]+|\b\d+\b", m.group(2)))
              for m in re.finditer(r"static const u8 (\w+)\[\d+\] = \{(.*?)\};", text, re.S)}
    edits = {m.group(1): [tuple(int(x.rstrip("u"), 0) for x in e)
                          for e in re.findall(r"\{\s*(\w+),\s*(\w+),\s*(\w+)\s*\}", m.group(2))]
             for m in re.finditer(r"static const struct edit (\w+)\[\] = \{(.*?)\};", text, re.S)}
    return [(n, arrays[s], arrays[k], edits[e])
            for n, s, k, e in re.findall(r'\{ "([\w-]+)",\s*(\w+),\s*(\w+),\s*sizeof\(\w+\),\s*(\w+),', text)]


def apply_rules(fx, rules):
    """Returns the fixture's chunks as bytearrays with `rules` applied, and the
    names of the rules that matched."""
    en = "<" if fx["arch"] == "arm" else ">"
    chunks = [bytearray.fromhex(c["hex"]) for c in fx["chunks"]]
    matched = []
    for name, sig, mask, edits in rules:
        for code in chunks:
            for i in range(len(code) - len(sig) + 1):
                if all(not mask[j] or code[i + j] == sig[j] for j in range(len(sig))):
                    matched.append(name)
                    for off, stock, patched in edits:
                        if struct.unpack_from(en + "I", code, i + off)[0] == stock:
                            struct.pack_into(en + "I", code, i + off, patched)
    return chunks, matched


def stock(fx):
    return apply_rules(fx, [])[0]


def old_arm_rewrite(fx):
    """bne -> b after `cmp r3,#0x8100`: what mesh-vlan-rx-zd/-sz did on ARM."""
    chunks = stock(fx)
    off = fx["site"] + 20 - fx["chunks"][0]["addr"]
    assert struct.unpack_from("<I", chunks[0], off)[0] == 0x1A000002
    struct.pack_into("<I", chunks[0], off, 0xEA000002)
    return chunks


# ---- emulation ---------------------------------------------------------------

class Left(Exception):
    pass


def deliver(fx, chunks, sent, mesh=True):
    """Runs the receive code on `sent` and returns the frame it hands on."""
    arm = fx["arch"] == "arm"
    lay = fx["layout"]
    en = "<" if arm else ">"
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM) if arm else Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_BIG_ENDIAN)
    reg = (lambda n: A.UC_ARM_REG_R0 + n) if arm else (lambda n: M.UC_MIPS_REG_0 + n)
    ranges = []
    uc.mem_map(TEXT, 0x100000)
    for c, code in zip(fx["chunks"], chunks):
        uc.mem_write(TEXT + c["addr"], bytes(code))
        ranges.append((TEXT + c["addr"], TEXT + c["addr"] + len(code)))
    for base in (STUBS, SKB, VAP, BUF, STACK):
        uc.mem_map(base, 0x10000)

    stubs = {}

    def stub(sym):
        if sym not in stubs:
            stubs[sym] = STUBS + 16 * len(stubs)
            uc.mem_write(stubs[sym], bytes.fromhex("1eff2fe1") if arm else bytes.fromhex("03e0000800000000"))
        return stubs[sym]

    def u32(addr):
        return struct.unpack(en + "I", uc.mem_read(addr, 4))[0]

    def put(addr, value):
        uc.mem_write(addr, struct.pack(en + "I", value & 0xFFFFFFFF))

    hi16 = {}
    for r in fx["relocs"]:
        p = TEXT + r["addr"]
        local = "text" in r and any(lo <= TEXT + r["text"] < hi for lo, hi in ranges)
        target = TEXT + r["text"] if local else stub(r["sym"])
        insn = u32(p)
        if arm and r["type"] in (28, 29):                    # R_ARM_CALL / R_ARM_JUMP24
            put(p, (insn & 0xFF000000) | (((target - p - 8) >> 2) & 0xFFFFFF))
        elif not arm and r["type"] == 4:                     # R_MIPS_26 against .text
            put(p, (insn & 0xFC000000) | (((TEXT + ((insn & 0x3FFFFFF) << 2)) >> 2) & 0x3FFFFFF))
        elif not arm and r["type"] == 5:                     # R_MIPS_HI16, paired with the LO16
            hi16[r["sym"]] = p
        elif not arm and r["type"] == 6:                     # R_MIPS_LO16
            if r["sym"] in hi16:
                h = hi16.pop(r["sym"])
                put(h, (u32(h) & 0xFFFF0000) | ((target + 0x8000) >> 16))
            put(p, (insn & 0xFFFF0000) | (target & 0xFFFF))
        # anything else (data words, movw/movt of trace strings) is not on a tested path

    prefix = lay.get("prefix", 0)
    data = BUF + 0x100
    uc.mem_write(data, bytes(prefix) + sent)
    put(SKB + lay["data"], data)
    put(SKB + lay["len"], prefix + len(sent))
    by_addr = {v: k for k, v in stubs.items()}
    args = [A.UC_ARM_REG_R0, A.UC_ARM_REG_R1, A.UC_ARM_REG_R2] if arm else \
           [M.UC_MIPS_REG_A0, M.UC_MIPS_REG_A1, M.UC_MIPS_REG_A2]
    ret = A.UC_ARM_REG_R0 if arm else M.UC_MIPS_REG_V0
    exit_at = TEXT + fx["exit"]
    problem = []

    def code_hook(uc, addr, size, _):
        if addr in by_addr:
            a, b, n = (uc.reg_read(x) for x in args)
            if by_addr[addr] == "memmove":
                uc.mem_write(a, bytes(uc.mem_read(b, n)))
                uc.reg_write(ret, a)
            elif by_addr[addr] == "skb_pull" and a == SKB:
                put(SKB + lay["len"], u32(SKB + lay["len"]) - b)
                put(SKB + lay["data"], u32(SKB + lay["data"]) + b)
                uc.reg_write(ret, u32(SKB + lay["data"]))
            else:
                problem.append("called %s" % by_addr[addr])
                uc.emu_stop()
        elif addr != exit_at and not STUBS <= addr < STUBS + 0x10000 and \
                not any(lo <= addr < hi for lo, hi in ranges):
            problem.append("left the fixture at .text+0x%x" % (addr - TEXT))
            uc.emu_stop()

    uc.hook_add(UC_HOOK_CODE, code_hook)
    if arm:
        uc.reg_write(reg(lay["skb_reg"]), SKB)
        uc.reg_write(reg(lay["vap_reg"]), VAP)
        put(VAP + lay["flags"], lay["mesh_flag"] if mesh else 0)
        uc.reg_write(A.UC_ARM_REG_SP, STACK + 0x8000)
    else:
        uc.reg_write(reg(lay["skb_reg"]), SKB)
        uc.reg_write(M.UC_MIPS_REG_V1, 0x400)                # the frame came from the offload radio
        uc.reg_write(M.UC_MIPS_REG_SP, STACK + 0x8000)
        uc.mem_write(exit_at, bytes(8))
        ranges.append((exit_at, exit_at + 8))
    uc.emu_start(TEXT + fx["entry"], exit_at, count=2000)
    pc = uc.reg_read(A.UC_ARM_REG_PC if arm else M.UC_MIPS_REG_PC)
    if problem or pc != exit_at:
        raise Left(problem[0] if problem else "stopped at .text+0x%x" % (pc - TEXT))
    start, length = u32(SKB + lay["data"]), u32(SKB + lay["len"])
    return bytes(uc.mem_read(start, length))


# ---- what must hold ----------------------------------------------------------

KINDS = ("ipv4", "arp", "ipv6")


class Arm(unittest.TestCase):
    """The ARM drivers already tell padded frames from unpadded ones, so they
    must be left alone: the old rewrite stops the padding being removed."""

    def versions(self, fx):
        patched, matched = apply_rules(fx, source_rules("arm"))
        return patched, matched

    def test_source_rules_leave_arm_code_alone(self):
        for fx in fixtures("arm"):
            patched, matched = self.versions(fx)
            self.assertEqual(matched, [], fx["name"])
            self.assertEqual(patched, stock(fx), fx["name"])

    def test_frames_arrive_whole(self):
        for fx in fixtures("arm"):
            for name, code in (("vendor", stock(fx)), ("source rules", self.versions(fx)[0])):
                for kind in KINDS + ("l2uf",):
                    whole = frame(kind, tagged=True)
                    for sent in (whole, frame(kind, tagged=True, padded=True)):
                        self.assertEqual(deliver(fx, code, sent, mesh=True), whole,
                                         "%s, %s, mesh link, tagged %s" % (fx["name"], name, kind))
                    plain = frame(kind)
                    for mesh in (True, False):
                        self.assertEqual(deliver(fx, code, plain, mesh), plain,
                                         "%s, %s, untagged %s" % (fx["name"], name, kind))
                    self.assertEqual(deliver(fx, code, whole, mesh=False), whole,
                                     "%s, %s, client, tagged %s" % (fx["name"], name, kind))

    def test_old_rewrite_left_the_padding_in(self):
        for fx in fixtures("arm"):
            code = old_arm_rewrite(fx)
            for kind in KINDS + ("l2uf",):
                sent = frame(kind, tagged=True, padded=True)
                self.assertEqual(deliver(fx, code, sent, mesh=True), sent, fx["name"])
                self.assertNotEqual(deliver(fx, code, sent, mesh=True), frame(kind, tagged=True))

    def test_old_rewrite_changed_nothing_else(self):
        for fx in fixtures("arm"):
            old, new = old_arm_rewrite(fx), stock(fx)
            for kind in PAYLOAD:
                for sent in (frame(kind), frame(kind, tagged=True)):
                    for mesh in (True, False):
                        self.assertEqual(deliver(fx, old, sent, mesh), deliver(fx, new, sent, mesh))


class Mips(unittest.TestCase):
    """The MIPS drivers take two bytes out of every tagged frame from the offload
    radio; the rule must stop that."""

    def test_vendor_code_corrupts_tagged_frames(self):
        for fx in fixtures("mips"):
            for kind in PAYLOAD:
                sent = frame(kind, tagged=True)
                got = deliver(fx, stock(fx), sent)
                self.assertEqual(got, sent[:16] + sent[18:], fx["name"])      # the EtherType is gone

    def test_rule_matches_once_and_frames_arrive_whole(self):
        for fx in fixtures("mips"):
            code, matched = apply_rules(fx, source_rules("mips"))
            self.assertEqual(len([m for m in matched if m.startswith("mesh-vlan-rx")]), 1, fx["name"])
            self.assertNotEqual(code, stock(fx))
            for kind in PAYLOAD:
                for sent in (frame(kind), frame(kind, tagged=True)):
                    self.assertEqual(deliver(fx, code, sent), sent, "%s %s" % (fx["name"], kind))

    def test_untagged_frames_never_change(self):
        for fx in fixtures("mips"):
            for kind in PAYLOAD:
                self.assertEqual(deliver(fx, stock(fx), frame(kind)), frame(kind))


def table():
    def verdict(got, whole, sent):
        if got == whole:
            return "whole"
        if got == sent:
            return "PADDING LEFT IN"
        return "CORRUPT (%+d bytes)" % (len(got) - len(whole))

    for fx in fixtures():
        arm = fx["arch"] == "arm"
        versions = [("vendor", stock(fx))]
        if arm:
            versions.append(("old rewrite", old_arm_rewrite(fx)))
        versions.append(("source rules", apply_rules(fx, source_rules(fx["arch"]))[0]))
        print("\n%s (%s)" % (fx["name"], fx["firmware"]))
        print("  %-34s %s" % ("frame", "  ".join("%-20s" % n for n, _ in versions)))
        rows = [("untagged " + k, frame(k), frame(k), True) for k in KINDS]
        for kind in PAYLOAD:
            whole = frame(kind, tagged=True)
            rows.append(("tagged %s" % kind, whole, whole, True))
            rows.append(("tagged %s, padded" % kind, frame(kind, tagged=True, padded=True), whole, True))
        # Not padded, but the two bytes after the inner tag read as an IPv4 EtherType.
        qinq = DST + SRC_MAC + b"\x81\x00" + TCI + b"\x81\x00\x08\x00" + PAYLOAD["ipv4"]
        rows.append(("tagged twice, inner VLAN 2048", qinq, qinq, True))
        if arm:
            rows.append(("client VAP: tagged ipv4", frame("ipv4", True), frame("ipv4", True), False))
            rows.append(("client VAP: tagged ipv4, padded", frame("ipv4", True, True), frame("ipv4", True), False))
        for label, sent, whole, mesh in rows:
            cells = []
            for _, code in versions:
                try:
                    cells.append(verdict(deliver(fx, code, sent, mesh), whole, sent))
                except Left as e:
                    cells.append(str(e))
            print("  %-34s %s" % (label, "  ".join("%-20s" % c for c in cells)))


if __name__ == "__main__":
    if "--table" in sys.argv:
        table()
    else:
        unittest.main(verbosity=2)
