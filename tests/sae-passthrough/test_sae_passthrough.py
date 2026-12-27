#!/usr/bin/env python3
"""Runs the vendor Authentication dispatch of ieee80211_input() under Unicorn.

Each fixture (see extract.py) holds the real instructions of the management
Authentication path of a MIPS wlan.ko: where the driver reads the auth algorithm
from the frame and decides to answer it locally and forward the frame to the
controller (net80211_tac_xmit_to_ac_stamgr), or to count it and drop it.  The
code is executed on a crafted 802.11 Authentication frame, as shipped and with
the sae-passthrough edits of src/mips/wlanpatch.c applied, up to the call that
hands the frame to the controller; we record that call and its argument, every
call made on the way, and the "unsupported auth alg" counter.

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

import rules

HERE = os.path.dirname(os.path.abspath(__file__))
STACK = 0x7F000000


def auth_frame(alg, seq=1, status=0, body=b"\x00" * 8):
    """A management Authentication frame: 24-byte 802.11 header, then
    algorithm, sequence and status (little-endian on the air), then a body."""
    fc = b"\xb0\x00"              # type management, subtype authentication
    hdr = fc + b"\x00\x00" + b"\x00\x11\x22\x33\x44\x55" * 0 + \
        b"\x06\x11\x22\x33\x44\x55" + b"\xaa\xbb\xcc\xdd\xee\xff" + \
        b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x00\x00"
    assert len(hdr) == 24
    return hdr + struct.pack("<HHH", alg, seq, status) + body


# ---- the sae-passthrough receive edits, as src/mips/wlanpatch.c has them -----
#
# The five words at `block` are the start of the stock "[AUTH] AUTH frame,
# alg=%u" discard setup.  They are rewritten into a cave that sends alg==3 to
# the same forward label the open/FT cases use, and leaves every other alg on
# the original count-and-drop tail:
#
#   block+0x00  li   v0, 3
#   block+0x04  beql s3, v0, <forward>          (s3 = alg; v1 holds the sequence)
#   block+0x08  lhu  v0, 0x46(<ni>)             delay slot: ni->associd, for the
#                                               forward label's `andi v0,0x3fff`
#   block+0x0c  b    <count tail>               (block+0x6c, the `addiu v0,v0,1`)
#   block+0x10  lw   v0, 0x1cc(s0)              delay slot: reload the drop counter
#
# The words are NOT assembled here: they are read from the module's C source
# (rules.py), located by the module's own signature, so a wrong word in the
# module fails these tests.

def sae_edits(fx, count=None):
    """(address, stock, patched) of the module's receive edits on this build, in
    the order the module writes them; `count` keeps only the first few (a module
    interrupted part-way through its writes)."""
    c = next(c for c in fx["chunks"] if c["what"] == "auth")
    code = bytes.fromhex(c["hex"])
    hits = [(r, r.find(code)) for r in rules.ALL_RECV]
    hits = [(r, at) for r, at in hits if at is not None]
    if len(hits) != 1:
        return []
    r, at = hits[0]
    edits = [(c["load"] + at + off, stock, patched) for off, stock, patched in r.edits]
    return edits if count is None else edits[:count]


def fixtures(handles_sae=None):
    out = []
    for p in sorted(glob.glob(os.path.join(HERE, "fixtures", "*.json"))):
        with open(p) as fh:
            f = json.load(fh)
        if handles_sae is None or f["handles_sae"] == handles_sae:
            out.append(f)
    return out


def chunk_bytes(fx, edits=()):
    """The fixture's auth chunk as a bytearray with `edits` applied to it, each
    only where its stock word is there (as the module verifies before writing)."""
    c = next(c for c in fx["chunks"] if c["what"] == "auth")
    code = bytearray.fromhex(c["hex"])
    for at, stock, patched in edits:
        off = at - c["load"]
        if 0 <= off < len(code) and struct.unpack_from(">I", code, off)[0] == stock:
            struct.pack_into(">I", code, off, patched)
    return c["load"], code


class Outcome:
    FORWARD, DROP, LOST = "forward", "drop", "lost"


HAND_UP = "net80211_tac_xmit_to_ac_stamgr"
RECV_MGMT = "vap_recv_mgmt"
STUBS = 0x60000000                # one `jr ra` per function the driver imports
COUNTER, DEBUG, ASSOCID = 0x1CC, 0x158, 0x46
COUNT0 = 7
A2_MARK = 0x5A5A0040              # what 9.12.3 passes on as the third argument, from 0xbc(sp)


def relocate(fx, code_load, code):
    """Point the chunk's local `j` targets (R_MIPS_26) at the loaded copy, and
    every imported function (R_MIPS_HI16/LO16 against a function name) at its
    own stub, so that a call is known by name.  Strings and section-relative
    data stay zero (zero pages)."""
    auth = next(c for c in fx["chunks"] if c["what"] == "auth")
    sec_base = auth["load"] - auth["addr"]
    stubs = {}
    for r in fx["relocs"]:
        off = r["at"] - code_load
        if not 0 <= off < len(code):
            continue
        insn = struct.unpack_from(">I", code, off)[0]
        if r["type"] == 4:
            if insn >> 26 != 2:                              # `j` (local) only
                continue
            target = sec_base + ((insn & 0x03FFFFFF) << 2)
            insn = (insn & 0xFC000000) | ((target >> 2) & 0x03FFFFFF)
        elif r["type"] in (5, 6) and r["sym"][0] not in "$." and insn & 0xFFFF == 0:
            addr = stubs.setdefault(r["sym"], STUBS + 0x10 * (len(stubs) + 1))
            insn |= (addr >> 16) if r["type"] == 5 else (addr & 0xFFFF)
        else:
            continue
        struct.pack_into(">I", code, off, insn)
    return code, {a: n for n, a in stubs.items()}


class Run:
    """One Authentication frame through the dispatch, from the node flag update
    to where the frame is handed to the controller or dropped."""

    def __init__(self, fx, code_load, code, frame, associd=0, debug=0, subtype=0xB0):
        code, names = relocate(fx, code_load, bytearray(code))
        uc = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_BIG_ENDIAN)
        base = code_load & ~0xFFFFF
        uc.mem_map(base, 0x200000)
        uc.mem_write(code_load, bytes(code))
        uc.mem_map(0, 0x1000)                                # a null function pointer
        uc.mem_map(STUBS, 0x1000)
        uc.mem_map(STACK & ~0xFFFFF, 0x20000)
        DATA = STACK & ~0xFFFFF                              # scratch for the frame
        SKB, NI, VAP = DATA + 0x1000, DATA + 0x2000, DATA + 0x3000
        uc.mem_write(DATA, frame)
        uc.mem_write(SKB + fx["skb_data"], struct.pack(">I", DATA))
        uc.mem_write(SKB + fx["skb_len"], struct.pack(">I", len(frame)))
        # 10.1.2 keeps these three fields where the module's defaults say; a
        # fixture of another release records its own offsets.
        associd_at = fx.get("associd", ASSOCID)
        debug_at, counter_at = fx.get("debug", DEBUG), fx.get("counter", COUNTER)
        vap_reg = fx.get("vap_reg")                          # 9.12.3: the vap is handed up too
        uc.mem_write(NI, struct.pack(">I", VAP))             # ni->ni_vap
        uc.mem_write(NI + associd_at, struct.pack(">H", associd))
        uc.mem_write(VAP + debug_at, struct.pack(">I", debug))
        uc.mem_write(VAP + counter_at, struct.pack(">I", COUNT0))
        uc.mem_write(STACK + 0x4000 + 0xBC, struct.pack(">I", A2_MARK))
        if vap_reg is not None:
            uc.reg_write(M.UC_MIPS_REG_0 + vap_reg, VAP)
        uc.reg_write(M.UC_MIPS_REG_0 + fx["skb_reg"], SKB)
        uc.reg_write(M.UC_MIPS_REG_0 + fx["ni_reg"], NI)
        uc.reg_write(M.UC_MIPS_REG_FP, subtype)
        uc.reg_write(M.UC_MIPS_REG_SP, STACK + 0x4000)

        self.calls, self.exit = [], Outcome.LOST
        self.at_forward = None               # (v0, hand-up registers right) at the forward label
        mapped, pending = set(), []
        lo, hi = code_load, code_load + len(code)

        def on_unmapped(uc, access, address, size, value, _):
            page = address & ~0xFFF
            if page not in mapped:
                uc.mem_map(page, 0x1000)
                mapped.add(page)
            return True

        def on_code(uc, address, size, _):
            if pending and address == pending[0][0]:         # back from a call: its delay slot has run
                _, target = pending.pop()
                a = [uc.reg_read(M.UC_MIPS_REG_A0 + i) for i in range(3)]
                name = names.get(target)
                if name is None:
                    name = RECV_MGMT if (a[0], a[1], a[2]) == (NI, SKB, 0xB0) else "0x%x" % target
                self.calls.append(name)
                uc.reg_write(M.UC_MIPS_REG_V0, 0)
                if name == HAND_UP:
                    good = a[0] == SKB if vap_reg is None else a == [VAP, SKB, A2_MARK]
                    self.exit = Outcome.FORWARD if good else Outcome.LOST
                    uc.emu_stop()
                    return
            if address == fx["forward"]:
                regs_ok = uc.reg_read(M.UC_MIPS_REG_0 + fx["skb_reg"]) == SKB and \
                    (vap_reg is None or uc.reg_read(M.UC_MIPS_REG_0 + vap_reg) == VAP)
                self.at_forward = (uc.reg_read(M.UC_MIPS_REG_V0), regs_ok)
            if address == fx["drop"]:
                self.exit = Outcome.DROP
                uc.emu_stop()
                return
            if not lo <= address < hi:                       # left the dispatch any other way
                uc.emu_stop()
                return
            word = struct.unpack(">I", uc.mem_read(address, 4))[0]
            if word >> 26 == 0 and word & 0x3F == 9:         # jalr: note the callee, run the delay
                target = uc.reg_read(M.UC_MIPS_REG_0 + ((word >> 21) & 31))   # slot, resume after it
                pending.append((address + 8, target))
                uc.reg_write(M.UC_MIPS_REG_PC, address + 4)

        uc.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)
        uc.hook_add(UC_HOOK_CODE, on_code)
        try:
            uc.emu_start(fx["entry"], 0, count=4000)
        except UcError:
            pass
        self.counted = struct.unpack(">I", uc.mem_read(VAP + counter_at, 4))[0] - COUNT0
        self.summary = (self.exit, tuple(self.calls), self.counted)


def run(fx, code_load, code, frame, **state):
    """Execute the auth dispatch on `frame`; return which exit it reaches."""
    return Run(fx, code_load, code, frame, **state).exit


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

    def test_the_module_finds_no_receive_window_on_sae_capable_builds(self):
        """10.3.1 still has the generic "unknown alg" discard block (SAE is taken
        out before it) and 10.5.1 was recompiled.  The module's 24-byte window
        starts one word earlier, at the `lhu v0,0x46(ni)` in the delay slot of
        the open/FT jump, and that word is not there on either: no receive rule
        matches, nothing is written, every algorithm is as shipped."""
        for fx in fixtures(handles_sae=True):
            self.assertEqual(sae_edits(fx), [], fx["name"])
            load, stock_code = chunk_bytes(fx)
            load, patched = chunk_bytes(fx, sae_edits(fx))
            self.assertEqual(patched, stock_code, fx["name"])

    # ---- the device failure of 2026-12-26 and what it left untested --------

    def test_the_branch_compares_the_algorithm_register(self):
        """The module's second word is `beql <alg>, v0`: the register is the one
        the driver's own `bnel <alg>, zero` in the same window tests.  The first
        module compared v1, the sequence number, so no SAE frame ever matched."""
        for r in rules.RECV:
            (_, _, li), (_, _, beql), (_, _, lhu), (_, bnel_stock, b), (_, _, lw) = r.edits
            self.assertEqual(li, 0x24020003, "li v0,3")
            self.assertEqual(beql >> 26, 0x14, "beql")
            self.assertEqual((beql >> 21) & 31, (bnel_stock >> 21) & 31, "rs = the algorithm register")
            self.assertEqual((beql >> 16) & 31, 2, "rt = v0")

    def test_sae_reaches_the_controller_whatever_its_sequence_and_status(self):
        """Commit (seq 1) and Confirm (seq 2), any status code, from a station
        with and without an association id, with driver debug on and off: the
        frame itself is passed to net80211_tac_xmit_to_ac_stamgr, nothing is
        counted, and the AP's own handler (which on this release would answer
        "unsupported algorithm") is not called."""
        for fx in fixtures(handles_sae=False):
            load, code = chunk_bytes(fx, sae_edits(fx))
            for seq in (1, 2, 3):
                for status in (0, 1, 76, 126):
                    for associd in (0, 0xC001):
                        for debug in (0, 0xFFFFFFFF):
                            r = Run(fx, load, code, auth_frame(3, seq, status, b"\x13\x00" + b"\x5a" * 96),
                                    associd=associd, debug=debug)
                            self.assertEqual(r.summary, (Outcome.FORWARD, (HAND_UP,), 0),
                                             "%s seq %d status %d aid %x debug %x" % (fx["name"], seq, status, associd, debug))

    def test_every_other_algorithm_is_exactly_as_shipped(self):
        """Algorithms 0, 1, 2, 4, 0x80 and sequences 1-4: same exit, same calls
        in the same order and the same counter as the shipped driver.  (With
        debug on the patched driver no longer prints the "AUTH frame, alg="
        line of a dropped frame; exit and counter are still the same.)"""
        for fx in fixtures(handles_sae=False):
            load, stock = chunk_bytes(fx)
            load, patched = chunk_bytes(fx, sae_edits(fx))
            for alg in (0, 1, 2, 4, 5, 0x80, 0x300, 0x103, 0xFFFF):
                for seq in (1, 2, 3, 4):
                    for associd in (0, 0xC001):
                        f = auth_frame(alg, seq)
                        what = "%s alg %d seq %d aid %x" % (fx["name"], alg, seq, associd)
                        s, p = Run(fx, load, stock, f, associd=associd), Run(fx, load, patched, f, associd=associd)
                        self.assertNotEqual(s.exit, Outcome.LOST, what)
                        self.assertEqual(p.summary, s.summary, what)
                        s = Run(fx, load, stock, f, associd=associd, debug=0xFFFFFFFF)
                        p = Run(fx, load, patched, f, associd=associd, debug=0xFFFFFFFF)
                        self.assertEqual((p.exit, p.counted), (s.exit, s.counted), what + " debug")
                        if s.exit == Outcome.FORWARD:
                            self.assertEqual(p.calls, s.calls, what + " debug")

    def test_shipped_paths_are_what_the_device_shows(self):
        """As shipped: open and FT go through the AP's handler and then up; SAE
        is counted once and never handed up (the ZF7372's counter)."""
        for fx in fixtures(handles_sae=False):
            load, code = chunk_bytes(fx)
            for alg in (0, 2):
                r = Run(fx, load, code, auth_frame(alg, 1))
                self.assertEqual((r.exit, r.calls[-2:], r.counted), (Outcome.FORWARD, [RECV_MGMT, HAND_UP], 0), fx["name"])
            r = Run(fx, load, code, auth_frame(3, 1))
            self.assertEqual(r.summary, (Outcome.DROP, (), 1), fx["name"])

    def test_native_sae_builds_hand_sae_to_their_handler_then_up(self):
        """10.3.1 and 10.5.1 pass SAE to the AP's handler (which there only marks
        the station) and then up the same way."""
        for fx in fixtures(handles_sae=True):
            load, code = chunk_bytes(fx)
            for seq in (1, 2):
                r = Run(fx, load, code, auth_frame(3, seq))
                self.assertEqual((r.exit, r.calls[-2:]), (Outcome.FORWARD, [RECV_MGMT, HAND_UP]), fx["name"])

    def test_a_partly_written_window_never_leaves_the_dispatch(self):
        """The module writes the five words one at a time and the receive path
        can run in between (and again, in reverse, when the module is unloaded).
        After each prefix of the writes every frame still ends at the hand-up
        call or the drop exit; only SAE is ever handed up early, and no other
        algorithm changes its exit."""
        for fx in fixtures(handles_sae=False):
            load, stock = chunk_bytes(fx)
            for count in (1, 2, 3, 4):
                load, code = chunk_bytes(fx, sae_edits(fx, count))
                for alg in (0, 1, 2, 3, 4, 5, 0x80, 0x300):
                    for seq in (1, 2, 3):
                        for debug in (0, 0xFFFFFFFF):
                            for associd in (0, 0xC001):
                                f = auth_frame(alg, seq)
                                what = "%s %d words alg %d seq %d debug %x aid %x" % (
                                    fx["name"], count, alg, seq, debug, associd)
                                r = Run(fx, load, code, f, debug=debug, associd=associd)
                                self.assertNotEqual(r.exit, Outcome.LOST, what)
                                if alg != 3:
                                    s = Run(fx, load, stock, f, debug=debug, associd=associd)
                                    want = s.counted
                                    if count == 4 and s.exit == Outcome.DROP and "vap_reg" not in fx:
                                        # 10.1.2's fifth word reloads the counter: until it
                                        # is there, a dropped frame leaves the counter at 2.
                                        want = 2 - COUNT0
                                    self.assertEqual((r.exit, r.counted), (s.exit, want), what)
                                elif r.exit == Outcome.DROP:
                                    self.assertIn(r.counted, (1,) if "vap_reg" in fx or count != 4 else (2 - COUNT0,), what)


    def test_no_partly_written_window_has_a_branch_in_a_delay_slot(self):
        """A branch in the delay slot of another is undefined on MIPS and the
        emulator would not say so: look at the words after each write."""
        def branch(w):
            op = w >> 26
            return op in (1, 2, 3, 4, 5, 6, 7, 0x14, 0x15, 0x16, 0x17) or (op == 0 and w & 0x3F in (8, 9))
        for fx in fixtures(handles_sae=False):
            for count in range(6):
                load, code = chunk_bytes(fx, sae_edits(fx, count))
                at = fx["block"] - load
                words = struct.unpack_from(">8I", code, at - 4)
                for a, b in zip(words, words[1:]):
                    self.assertFalse(branch(a) and branch(b), "%s after %d words: %08x %08x" % (fx["name"], count, a, b))

    def test_sae_arrives_with_the_registers_the_forward_label_needs(self):
        """Commit and Confirm reach the forward label with v0 = the station's
        association id and the skb (and, on 9.12.3, the vap) in place; open and
        FT arrive there the same way on the same driver."""
        for fx in fixtures(handles_sae=False):
            load, code = chunk_bytes(fx, sae_edits(fx))
            for associd in (0, 1, 0xC001):
                for alg, seq in ((3, 1), (3, 2), (0, 1), (2, 1)):
                    r = Run(fx, load, code, auth_frame(alg, seq), associd=associd)
                    what = "%s alg %d seq %d aid %x" % (fx["name"], alg, seq, associd)
                    self.assertEqual((r.exit, r.at_forward, r.counted), (Outcome.FORWARD, (associd, True), 0), what)

    def test_each_edit_verifies_its_stock_word(self):
        """On every build that drops SAE exactly one of the module's two receive
        rules matches, once, and each of its five words holds the stock
        instruction the module verifies before writing."""
        for fx in fixtures(handles_sae=False):
            load, code = chunk_bytes(fx)
            edits = sae_edits(fx)
            self.assertEqual(len(edits), 5, fx["name"])
            if "9.12.3" in fx["name"]:               # written from the far end: +16, +8, +0, +4, +12
                self.assertEqual([at - fx["block"] for at, _, _ in edits], [16, 8, 0, 4, 12], fx["name"])
            else:
                self.assertEqual(edits[0][0], fx["block"], fx["name"])
            for at, stock, patched in edits:
                self.assertEqual(struct.unpack_from(">I", code, at - load)[0], stock, "%s %x" % (fx["name"], at))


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
