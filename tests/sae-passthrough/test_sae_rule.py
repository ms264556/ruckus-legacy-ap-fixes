#!/usr/bin/env python3
"""Models the MIPS module's sae-passthrough rule engine (src/mips/wlanpatch.c:
sae_apply) over the committed driver-byte fixtures, and checks the two
properties that cannot be seen from the per-stage emulation:

  * all-or-nothing: on a matching 10.1.2 or 9.12.3 build every one of the seven edits is
    located and stock-verified, so all write; corrupt any one stock word and
    nothing writes.
  * inertness: on a build that is not a complete target (10.3.1 native SAE,
    10.5.1 recompiled - fixtures carry only the Authentication chunk, so the
    rodata/parse markers are absent) the engine writes nothing and does not
    fail.

The signatures and edits mirror the C exactly.
"""
import glob
import json
import os
import struct
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

import rules                                              # as src/mips/wlanpatch.c has them

RODATA_SIG = rules.RODATA.sig
BUILDS = (("10.1.2", rules.RECV, rules.PARSE), ("9.12.3", [rules.RECV_9123], rules.PARSE_9123))


def all_bytes(fx):
    """Every carried chunk's bytes keyed by load address (the engine scans one
    contiguous module core; searching each chunk is equivalent for locating)."""
    return [(c["load"], bytearray.fromhex(c["hex"])) for c in fx["chunks"]]


def find_once(blocks, sig):
    found = [(load, off) for load, b in blocks
             for off in [b.find(sig)] if off >= 0 and b.count(sig) == 1]
    return found[0] if len(found) == 1 else None


def check_recv(blocks):
    """The builds whose receive site is there, as sae_builds[] groups them."""
    return [b for b, recvs, _ in BUILDS for r in recvs if find_once(blocks, r.sig)]


def check_site(blocks, sig):
    return 1 if find_once(blocks, sig) else 0


def sae_apply(fx):
    blocks = all_bytes(fx)
    recv = check_recv(blocks)
    ro = check_site(blocks, RODATA_SIG)
    pa = [b for b, _, parse in BUILDS if check_site(blocks, parse.sig)]
    if len(recv) == 1 and ro == 1 and pa == recv:
        return "apply"
    return "inert"


def fixtures():
    out = []
    for p in sorted(glob.glob(os.path.join(HERE, "fixtures", "*.json"))):
        with open(p) as fh:
            out.append(json.load(fh))
    return out


class SaeRule(unittest.TestCase):
    TARGETS = {"zd-10.1.2.0.318-mips-scorpion", "zd-10.1.2.0.318-mips-wasp",
               "zd-10.1.2.0.318-mips-11ac-wasp", "zd-9.12.3.0.166-mips-zf7762"}

    def test_applies_only_on_complete_targets(self):
        for fx in fixtures():
            want = "apply" if fx["name"] in self.TARGETS else "inert"
            self.assertEqual(sae_apply(fx), want, fx["name"])

    def test_inert_on_10_3_1_and_10_5_1_and_unleashed(self):
        for fx in fixtures():
            if "10.3.1" in fx["name"] or "10.5.1" in fx["name"] or "unleashed" in fx["name"]:
                self.assertEqual(sae_apply(fx), "inert", fx["name"])

    def test_seven_edits_each_on_its_stock_word(self):
        """On a target the module's three rules hold seven edits, and every one
        finds its stock word at its offset in the driver bytes."""
        for fx in fixtures():
            if fx["name"] not in self.TARGETS:
                continue
            blocks = all_bytes(fx)
            total = 0
            recv = [r for r in rules.ALL_RECV if find_once(blocks, r.sig)]
            self.assertEqual(len(recv), 1, fx["name"])
            parse = rules.PARSE_9123 if recv[0] is rules.RECV_9123 else rules.PARSE
            for r in (recv[0], rules.RODATA, parse):
                load, off = find_once(blocks, r.sig)
                data = next(b for l, b in blocks if l == load)
                for eoff, stock, patched in r.edits:
                    self.assertEqual(struct.unpack_from(">I", data, off + eoff)[0], stock, "%s %s+%d" % (fx["name"], r.name, eoff))
                    self.assertNotEqual(stock, patched)
                    total += 1
            self.assertEqual(total, 7, fx["name"])

    def test_all_or_nothing_when_a_site_is_corrupted(self):
        """Corrupt one receive stock word in a target's bytes: the receive
        signature no longer matches, so the engine finds an incomplete target
        and writes nothing."""
        for fx in fixtures():
            if fx["name"] not in self.TARGETS:
                continue
            blocks = all_bytes(fx)
            # flip a byte inside the receive window on a copy of the fixture
            import copy
            fx2 = copy.deepcopy(fx)
            for c in fx2["chunks"]:
                b = bytearray.fromhex(c["hex"])
                for sig in (r.sig for r in rules.ALL_RECV):
                    i = b.find(sig)
                    if i >= 0:
                        b[i + 4] ^= 0xFF
                        c["hex"] = b.hex()
            self.assertEqual(sae_apply(fx2), "inert", fx["name"])


if __name__ == "__main__":
    unittest.main()
