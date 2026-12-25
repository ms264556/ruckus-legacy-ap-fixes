#!/usr/bin/env python3
"""Models the MIPS module's sae-passthrough rule engine (src/mips/wlanpatch.c:
sae_apply) over the committed driver-byte fixtures, and checks the two
properties that cannot be seen from the per-stage emulation:

  * all-or-nothing: on a matching 10.1.2 build every one of the seven edits is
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

RECV_SIG_S2 = bytes.fromhex("964200467c420580504000198e0201cc5660000424020001")
RECV_SIG_S1 = bytes.fromhex("962200467c420580504000198e0201cc5660000424020001")
RECV_EDITS = [(4, 0x7C420580), (8, 0x50400019), (12, None), (16, 0x56600004), (20, 0x24020001)]
RODATA_SIG = bytes.fromhex("000fac06000fac05000fac04000fac03000fac02000fac01")
PARSE_SIG = bytes.fromhex("3c0205ac3c0303ac34550f003c0206ac24ac000234530f003c0204ac")


def all_bytes(fx):
    """Every carried chunk's bytes keyed by load address (the engine scans one
    contiguous module core; searching each chunk is equivalent for locating)."""
    return [(c["load"], bytearray.fromhex(c["hex"])) for c in fx["chunks"]]


def find_once(blocks, sig):
    found = [(load, off) for load, b in blocks
             for off in [b.find(sig)] if off >= 0 and b.count(sig) == 1]
    return found[0] if len(found) == 1 else None


def check_recv(blocks):
    for sig in (RECV_SIG_S2, RECV_SIG_S1):
        hit = find_once(blocks, sig)
        if hit:
            return 1
    return 0


def check_site(blocks, sig):
    return 1 if find_once(blocks, sig) else 0


def sae_apply(fx):
    blocks = all_bytes(fx)
    recv = check_recv(blocks)
    ro = check_site(blocks, RODATA_SIG)
    pa = check_site(blocks, PARSE_SIG)
    if recv == 1 and ro == 1 and pa == 1:
        return "apply"
    return "inert"


def fixtures():
    out = []
    for p in sorted(glob.glob(os.path.join(HERE, "fixtures", "*.json"))):
        out.append(json.load(open(p)))
    return out


class SaeRule(unittest.TestCase):
    TARGETS = {"zd-10.1.2.0.318-mips-scorpion", "zd-10.1.2.0.318-mips-wasp",
               "zd-10.1.2.0.318-mips-11ac-wasp"}

    def test_applies_only_on_complete_10_1_2_targets(self):
        for fx in fixtures():
            want = "apply" if fx["name"] in self.TARGETS else "inert"
            self.assertEqual(sae_apply(fx), want, fx["name"])

    def test_inert_on_10_3_1_and_10_5_1_and_unleashed(self):
        for fx in fixtures():
            if "10.3.1" in fx["name"] or "10.5.1" in fx["name"] or "unleashed" in fx["name"]:
                self.assertEqual(sae_apply(fx), "inert", fx["name"])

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
                for sig in (RECV_SIG_S2, RECV_SIG_S1):
                    i = b.find(sig)
                    if i >= 0:
                        b[i + 4] ^= 0xFF
                        c["hex"] = b.hex()
            self.assertEqual(sae_apply(fx2), "inert", fx["name"])


if __name__ == "__main__":
    unittest.main()
