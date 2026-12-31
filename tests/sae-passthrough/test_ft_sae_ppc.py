#!/usr/bin/env python3
"""802.11r for WPA3 on 10.3.1 (ft-sae of the PowerPC module): the module's own load and
unload, run on the host over windows made from its signatures.

SAE_DRIVERS_PPC=a/wlan.ko:b/wlan.ko runs it over vendor drivers as well. Each is given with
what it must be: `10.3.1=path` has the three places, any other name none of them.
"""
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

import test_sae_module as module
from test_sae_module import CC, COMMON, source, whole_source

NAMES = ("parse_suite", "parse_index", "beacon")
WORDS = {"parse_suite": (0x3D200CAC, 0x3D2009AC), "parse_index": (0x3800000C, 0x38000004), "beacon": (0x000FAC0C, 0x000FAC09)}


def window(name):
    text = source("ppc")
    raw = re.search(r"sig_ft_%s\[\] = \{(.*?)\};" % name, text, re.S).group(1)
    return bytes(int(x, 16) for x in re.findall(r"0x[0-9a-f]+", raw))


@unittest.skipUnless(CC, "no host C compiler")
class FtSaePpc(unittest.TestCase):
    load = module.SaeModule.load

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="ft-sae-ppc-")
        src, cls.exe = os.path.join(cls.dir, "h.c"), os.path.join(cls.dir, "h")
        with open(src, "w") as fh:
            fh.write(whole_source("ppc"))
        subprocess.run([CC, "-O2", "-w", "-I", COMMON, "-o", cls.exe, src], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir)

    def image(self, **other):
        """The three windows among other bytes; a name given replaces its window."""
        return b"\x60\x00\x00\x00" * 8 + (b"\x7c\x08\x02\xa6" * 4).join(other.get(n, window(n)) for n in NAMES) + b"\x60\x00\x00\x00" * 8

    def test_three_words_go_in_and_come_out(self):
        image = self.image()
        result, writes, back, patched, reverted = self.load(image, self.exe, "0")
        self.assertEqual((result[0], len(writes), len(back)), (0, 3, 3))
        want = bytearray(image)
        for name in NAMES:
            stock, word = WORDS[name]
            at = image.index(window(name)) + window(name).index(struct.pack(">I", stock))
            struct.pack_into(">I", want, at, word)
        self.assertEqual(patched, bytes(want))
        self.assertEqual(reverted, image)

    def test_nothing_is_written_unless_all_three_are_there_once(self):
        odd = {n: window(n).replace(struct.pack(">I", WORDS[n][0]), b"\x12\x34\x56\x78") for n in NAMES}
        for name in NAMES:
            for what, image in (("absent", self.image(**{name: b""})), ("another word", self.image(**{name: odd[name]})),
                                ("twice", self.image() + window(name))):
                _, writes, _, patched, _ = self.load(image, self.exe, "0")
                self.assertEqual((writes, patched), ([], image), "%s: %s" % (name, what))

    def test_a_word_that_does_not_take_leaves_the_driver_as_it_was(self):
        for stuck in (1, 2, 3):
            result, _, _, patched, _ = self.load(self.image(), self.exe, "0", str(stuck))
            self.assertEqual((result[0], patched), (-5, self.image()), stuck)

    @unittest.skipUnless(os.environ.get("SAE_DRIVERS_PPC"), "SAE_DRIVERS_PPC names no driver")
    def test_over_vendor_drivers(self):
        for item in os.environ["SAE_DRIVERS_PPC"].split(":"):
            release, path = item.split("=", 1)
            with open(path, "rb") as fh:
                image = fh.read()
            image = image[:len(image) & ~3]
            _, writes, _, patched, reverted = self.load(image, self.exe, "0")
            words = sorted(struct.unpack_from(">I", image, at)[0] for at, _ in writes)
            sys.stderr.write("\n  %s: %d words at %s\n" % (release, len(writes), " ".join("0x%x" % at for at, _ in writes)))
            ft = {w[0] for w in WORDS.values()}
            self.assertEqual(ft & set(words), ft if release == "10.3.1" else set(), release)
            if release == "10.3.1":
                self.assertEqual(len(writes), 3, "a rule of another release found its place")
            self.assertEqual(reverted, image, release)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]])
