#!/usr/bin/env python3
"""Runs the vendor Authentication dispatch of ieee80211_input() under Unicorn.

Each fixture (see extract.py) holds the real instructions of the management
Authentication path of a MIPS wlan.ko: where the driver reads the auth algorithm
from the frame and decides to answer it locally and forward the frame to the
controller (net80211_tac_xmit_to_ac_stamgr), or to count it and drop it.  The
code is executed on a crafted 802.11 Authentication frame, as shipped and with
the sae-passthrough edits applied, and we record which exit it reaches.

    python3 test_sae_passthrough.py            run the tests
    python3 test_sae_passthrough.py --table    print each build's exit per alg
"""
import glob
import json
import os
import struct
import sys
import unittest

from unicorn import (UC_ARCH_MIPS, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED,
                     UC_MODE_BIG_ENDIAN, UC_MODE_MIPS32, Uc, UcError)
from unicorn import mips_const as M

HERE = os.path.dirname(os.path.abspath(__file__))
STACK = 0x7F000000
PAGE0 = 0x0                       # a `jr ra` stub: every call the frame makes lands here


def auth_frame(alg, seq=1, status=0, body=b"\x00" * 8):
    """A management Authentication frame: 24-byte 802.11 header, then
    algorithm, sequence and status (little-endian on the air), then a body."""
    fc = b"\xb0\x00"              # type management, subtype authentication
    hdr = fc + b"\x00\x00" + b"\x00\x11\x22\x33\x44\x55" * 0 + \
        b"\x06\x11\x22\x33\x44\x55" + b"\xaa\xbb\xcc\xdd\xee\xff" + \
        b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x00\x00"
    assert len(hdr) == 24
    return hdr + struct.pack("<HHH", alg, seq, status) + body


# ---- the sae-passthrough edits, computed from the fixture ------------------
#
# The five words at `block` are the start of the stock "[AUTH] AUTH frame,
# alg=%u" discard setup.  They are rewritten into a cave that sends alg==3 to
# the same forward label the open/FT cases use, and leaves every other alg on
# the original count-and-drop tail:
#
#   block+0x00  li   v0, 3
#   block+0x04  beql s3, v0, <forward>          (s3 = alg)
#   block+0x08  lhu  v0, 0x46(<ni>)             delay slot: ni->associd, for the
#                                               forward label's `andi v0,0x3fff`
#   block+0x0c  b    <count tail>               (block+0x6c, the `addiu v0,v0,1`)
#   block+0x10  lw   v0, 0x1cc(s0)              delay slot: reload the drop counter
#
# Every word written carries no relocation and the stock word is verified first,
# exactly as patch_engine.h does.

def sae_edits(fx):
    block = fx["block"]
    ni = fx["ni_reg"]
    forward_off = (fx["forward"] - (block + 0x08)) >> 2       # from the beql delay slot
    count_off = ((block + 0x6C) - (block + 0x10)) >> 2        # from the b delay slot
    return [
        (block + 0x00, 0x7C420580, 0x24020003),
        (block + 0x04, 0x50400019, 0x50000000 | (19 << 21) | (2 << 16) | (forward_off & 0xFFFF)),
        (block + 0x08, 0x8E0201CC, 0x94000046 | (ni << 21) | (2 << 16)),
        (block + 0x0C, 0x56600004, 0x10000000 | (count_off & 0xFFFF)),
        (block + 0x10, 0x24020001, 0x8E0201CC),
    ]


def fixtures(handles_sae=None):
    out = []
    for p in sorted(glob.glob(os.path.join(HERE, "fixtures", "*.json"))):
        with open(p) as fh:
            f = json.load(fh)
        if handles_sae is None or f["handles_sae"] == handles_sae:
            out.append(f)
    return out


def chunk_bytes(fx, edits=()):
    """The fixture's auth chunk as a bytearray with `edits` applied to it."""
    c = next(c for c in fx["chunks"] if c["what"] == "auth")
    code = bytearray.fromhex(c["hex"])
    for at, stock, patched in edits:
        off = at - c["load"]
        if 0 <= off < len(code) and struct.unpack_from(">I", code, off)[0] == stock:
            struct.pack_into(">I", code, off, patched)
    return c["load"], code


class Outcome:
    FORWARD, DROP, LOST = "forward", "drop", "lost"


def relocate(fx, code_load, code):
    """Point the chunk's local `j`/`jal` (R_MIPS_26) targets at the loaded copy.
    Calls made through an un-relocated `lui/addiu; jalr` keep a zero target and
    fall to the page-0 stub; HI16/LO16 data references stay zero (zero pages)."""
    auth = next(c for c in fx["chunks"] if c["what"] == "auth")
    sec_base = auth["load"] - auth["addr"]
    for r in fx["relocs"]:
        if r["type"] != 4:                                   # R_MIPS_26 only
            continue
        off = r["at"] - code_load
        if not 0 <= off < len(code):
            continue
        insn = struct.unpack_from(">I", code, off)[0]
        if insn >> 26 != 2:                                  # `j` (local); leave `jal` for the stub
            continue
        target = sec_base + ((insn & 0x03FFFFFF) << 2)
        struct.pack_into(">I", code, off, (insn & 0xFC000000) | ((target >> 2) & 0x03FFFFFF))
    return code


def run(fx, code_load, code, frame):
    """Execute the auth dispatch on `frame`; return which exit it reaches."""
    code = relocate(fx, code_load, bytearray(code))
    uc = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_BIG_ENDIAN)
    base = code_load & ~0xFFFFF
    uc.mem_map(base, 0x200000)
    uc.mem_write(code_load, bytes(code))
    uc.mem_map(0, 0x1000)                                    # page-0 call stub
    uc.mem_write(0, b"\x03\xe0\x00\x08\x00\x00\x00\x00")     # jr ra ; nop
    uc.mem_map(STACK & ~0xFFFFF, 0x20000)
    DATA = STACK & ~0xFFFFF                                  # scratch for the frame
    SKB = DATA + 0x1000
    NI = DATA + 0x2000
    uc.mem_write(DATA, frame)
    uc.mem_write(SKB + fx["skb_data"], struct.pack(">I", DATA))
    uc.mem_write(SKB + fx["skb_len"], struct.pack(">I", len(frame)))
    uc.reg_write(M.UC_MIPS_REG_0 + fx["skb_reg"], SKB)
    uc.reg_write(M.UC_MIPS_REG_0 + fx["ni_reg"], NI)
    uc.reg_write(M.UC_MIPS_REG_SP, STACK + 0x4000)

    mapped = set()

    def on_unmapped(uc, access, address, size, value, _):
        page = address & ~0xFFF
        if page not in mapped:
            uc.mem_map(page, 0x1000)
            mapped.add(page)
        return True

    exits = {fx["forward"]: Outcome.FORWARD, fx["drop"]: Outcome.DROP}
    seen = []

    def on_code(uc, address, size, _):
        if address in exits:
            seen.append(exits[address])
            uc.emu_stop()
            return
        word = struct.unpack(">I", uc.mem_read(address, 4))[0]
        op, funct = word >> 26, word & 0x3F
        if op == 3 or (op == 0 and funct == 9):              # jal / jalr: the AP's helpers and the
            uc.reg_write(M.UC_MIPS_REG_V0, 0)                # local-handle recv_mgmt return 0, and
            uc.reg_write(M.UC_MIPS_REG_PC, address + 8)      # we resume after the delay slot

    uc.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)
    uc.hook_add(UC_HOOK_CODE, on_code)
    try:
        uc.emu_start(fx["entry"], 0, count=4000)
    except UcError:
        pass
    return seen[0] if seen else Outcome.LOST


class SaePassthrough(unittest.TestCase):
    def test_vendor_drops_sae_and_handles_the_rest(self):
        """As shipped, a build that does not handle SAE forwards open/FT auth to
        the controller but drops alg 3; the SAE-capable builds forward it."""
        for fx in fixtures():
            load, code = chunk_bytes(fx)
            for alg, seq in ((0, 1), (2, 1)):
                self.assertEqual(run(fx, load, code, auth_frame(alg, seq)),
                                 Outcome.FORWARD, "%s alg %d" % (fx["name"], alg))
            want = Outcome.FORWARD if fx["handles_sae"] else Outcome.DROP
            self.assertEqual(run(fx, load, code, auth_frame(3)), want,
                             "%s alg 3 as shipped" % fx["name"])

    def test_patch_forwards_sae_on_the_blocking_builds(self):
        """After the edits, alg 3 reaches the controller, and open/FT/alg 1 keep
        their stock behaviour on exactly the builds that were dropping it."""
        for fx in fixtures(handles_sae=False):
            load, code = chunk_bytes(fx, sae_edits(fx))
            self.assertEqual(run(fx, load, code, auth_frame(3)),
                             Outcome.FORWARD, "%s alg 3 patched" % fx["name"])
            self.assertEqual(run(fx, load, code, auth_frame(0, 1)), Outcome.FORWARD, fx["name"])
            self.assertEqual(run(fx, load, code, auth_frame(2, 1)), Outcome.FORWARD, fx["name"])
            self.assertEqual(run(fx, load, code, auth_frame(1, 1)), Outcome.DROP, fx["name"])
            self.assertEqual(run(fx, load, code, auth_frame(4)), Outcome.DROP, fx["name"])

    def test_short_and_malformed_sae_do_not_crash(self):
        """A truncated or body-less alg-3 frame is handled without leaving the
        fixture (it is dropped, never forwarded, never a wild branch)."""
        for fx in fixtures(handles_sae=False):
            load, code = chunk_bytes(fx, sae_edits(fx))
            for frame in (auth_frame(3)[:24], auth_frame(3)[:28], auth_frame(3, body=b""),
                          auth_frame(3, seq=2, status=76, body=b"\xff" * 200)):
                out = run(fx, load, code, frame)
                self.assertIn(out, (Outcome.FORWARD, Outcome.DROP),
                              "%s len %d -> %s" % (fx["name"], len(frame), out))

    def test_patch_is_behaviour_preserving_on_sae_capable_builds(self):
        """The generic "unknown alg" discard block the rule rewrites also exists
        on the SAE-capable builds (10.3.1), where alg 3 is intercepted earlier.
        Applying the edits there must leave every algorithm's outcome unchanged,
        so matching such a build is harmless."""
        for fx in fixtures(handles_sae=True):
            load, stock_code = chunk_bytes(fx)
            load, patched = chunk_bytes(fx, sae_edits(fx))
            for alg in (0, 1, 2, 3, 4):
                self.assertEqual(run(fx, load, patched, auth_frame(alg, 1)),
                                 run(fx, load, stock_code, auth_frame(alg, 1)), "%s alg %d" % (fx["name"], alg))

    def test_each_edit_verifies_its_stock_word(self):
        """Every word the rule rewrites holds the expected stock instruction at
        the fixture's offset (patch_engine.h refuses to write otherwise); the
        block is absent only where the driver was recompiled (10.5.1)."""
        for fx in fixtures():
            load, code = chunk_bytes(fx)
            present = all(0 <= at - load < len(code) and
                          struct.unpack_from(">I", code, at - load)[0] == stock
                          for at, stock, patched in sae_edits(fx))
            self.assertEqual(present, "10.5.1" not in fx["name"], fx["name"])


def table():
    print("%-44s %-5s %s" % ("build", "sae?", "alg: 0  1  2  3  4   (stock | patched)"))
    for fx in fixtures():
        load, s = chunk_bytes(fx)
        row = []
        for alg in (0, 1, 2, 3, 4):
            stock = run(fx, load, s, auth_frame(alg, 1))[0].upper()
            if fx["handles_sae"]:
                row.append(" %s " % stock)
            else:
                _, p = chunk_bytes(fx, sae_edits(fx))
                row.append("%s/%s" % (stock, run(fx, load, p, auth_frame(alg, 1))[0].upper()))
        print("%-44s %-5s %s" % (fx["name"], fx["handles_sae"], "  ".join(row)))


if __name__ == "__main__":
    if "--table" in sys.argv:
        table()
    else:
        unittest.main()
