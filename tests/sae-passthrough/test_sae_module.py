#!/usr/bin/env python3
"""Compiles the sae-passthrough part of src/mips/wlanpatch.c for this host and
runs its sae_apply() and sae_revert() - the module's own code, not a model of it
- over whole driver images.

The C is taken as it stands between its "rules: sae-passthrough" and "rule
table" headings, with patch_engine.h.  The drivers are big-endian, so on a
little-endian host the edit words are byte-swapped before the run; the
signatures are bytes and need nothing.  wlanpatch_flush() records every write,
which gives the order the module writes and puts back its words.

The made-up images (the three sites' signatures between filler) always run.  The
vendor drivers are not redistributable: name them in SAE_DRIVERS, separated by
":", to run over them too.  A driver is known by its SHA-256.

    SAE_DRIVERS=a/wlan.ko:b/wlan.ko python3 test_sae_module.py
"""
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

import rules

HERE = os.path.dirname(os.path.abspath(__file__))
COMMON = os.path.join(HERE, "..", "..", "src", "common")
CC = os.environ.get("HOSTCC") or shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")

PATCHABLE = {                     # SHA-256 (12) -> build
    "4c95ef6aa751": "10.1.2 scorpion",
    "d8595bbcaec7": "10.1.2 wasp",
    "f42c30b57683": "10.1.2 11ac-wasp",
    "e35e8b07085a": "10.1.1 R600",  # the same code as 10.1.2, tried on no AP; the hook sets sae=1 for 9.12.3 only
    "ad4392d0ab5b": "9.12.3 zf7762",
    "5090cb8b0ab0": "Unleashed 200.7 scorpion",
}
INERT = {
    "f48939390eff": "10.3.1 scorpion",
    "93fdbc159928": "10.5.1 scorpion",
    "ef75b8182a60": "9.12.3 R600",
    "8a1d05bdde57": "9.8.3 zf7372",
    "a45d09ad960d": "9.8.3 zf7962",
    "bffc79cab2fd": "9.8.3 R600",
    "2d22b9b0c0ec": "9.9.1 R600",
    "372379353121": "9.10.2 R600",
    "c993b4e76eb8": "9.13.3 R600",
    "07cfa6138b18": "10.0.1 R600",
    "811c446ce257": "10.2.1 R600",
    "26547e455eda": "10.3.0 R600",
    "aaa5abf73a53": "10.4.0 R600",
    "e2c6cc46d9c6": "10.4.1 R600",
    "d069921c9c18": "10.5.0 R600",
    "dd0f05372d3f": "SmartZone 2.6",
    "dc541ff2b6d5": "Unleashed 200.5",
}
# 9.12.3: where the seven words are in the driver file, in the order written
SITES_9123 = [(0x16FE0, 0x14600040, 0x00000000), (0x16FD8, 0x10400011, 0x96620042),
              (0x16FD0, 0x8E023810, 0x24020003), (0x16FD4, 0x7C420580, 0x14620012),
              (0x16FDC, 0x00000000, 0x1000FFA3), (0x57138, 0x000FAC06, 0x000FAC08),
              (0x0AB8C, 0x3C0306AC, 0x3C0308AC)]

# The module's routines are MIPS code: here only their addresses count, and the interrupts are not ours to stop.
FT_HOST = r"""
#define ft_sae_beacon_1012 ((const u8 *)0x87b69a5cUL)
#define ft_sae_beacon_9123 ((const u8 *)0x87b612c4UL)
#define ft_sae_parse_1012  ((const u8 *)0xc0337ffcUL)
#define ft_sae_parse_9123  ((const u8 *)0x87b68000UL)
static u32 ft_irq_off(void) { return 0; }
static void ft_irq_back(u32 status) { }
"""
FT_AT = {"ft_sae_beacon_1012": 0x87B69A5C, "ft_sae_beacon_9123": 0x87B612C4,
         "ft_sae_parse_1012": 0xC0337FFC, "ft_sae_parse_9123": 0x87B68000}

MAIN = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const unsigned char *image;
static unsigned char *stock;
static int writes, stuck;               /* the write that does not take, counted from 1 */
void wlanpatch_flush(volatile u32 *p)
{
    u32 w;
    const unsigned char *b = (const unsigned char *)&w;

    if (++writes == stuck)
        memcpy((void *)p, stock + ((const unsigned char *)p - image), 4);
    w = *p;
    printf("write %lu %02x%02x%02x%02x\n", (unsigned long)((const unsigned char *)p - image),
           b[0], b[1], b[2], b[3]);
}

static void to_target(const struct edit *e, unsigned n)
{
    const union { u32 w; unsigned char b[4]; } host = { 1 };
    struct edit *m = (struct edit *)e;
    unsigned i;

    for (i = 0; host.b[0] != LITTLE && i < n; i++) {
        m[i].stock = __builtin_bswap32(m[i].stock);
        m[i].patched = __builtin_bswap32(m[i].patched);
    }
}

static void save(const char *path, const unsigned char *d, long n)
{
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(d, 1, n, f) != (size_t)n || fclose(f))
        exit(3);
}

int main(int argc, char **argv)
{
    struct mp_tally t;
    unsigned char *d;
    long n;
    int rc;
    FILE *f = fopen(argv[1], "rb");

    if (argc != 4 || !f || fseek(f, 0, SEEK_END) || (n = ftell(f)) <= 0 || fseek(f, 0, SEEK_SET))
        return 2;
    d = malloc(n);
    if (!d || fread(d, 1, n, f) != (size_t)n)
        return 2;
    image = d;
    stock = malloc(n);
    memcpy(stock, d, n);
    SWAPS
    rc = sae_apply((unsigned long)d, (unsigned long)n, &t);
    printf("apply %d %d %d %d %d\n", rc, t.matched, t.written, t.already, t.failed);
    save(argv[2], d, n);
    printf("revert\n");
    sae_revert();
    save(argv[3], d, n);
    return 0;
}
"""


def harness_source():
    with open(rules.C_SOURCE) as fh:
        text = fh.read()
    part = text[text.index("/* ---- rules: sae-passthrough"):text.index("/* ---- rule table")]
    part = part.replace("static const struct edit ", "static struct edit ")
    swaps = "\n    ".join("to_target(%s, sizeof(%s) / sizeof(%s[0]));" % (n, n, n)
                          for n in re.findall(r"static struct edit (\w+)\[\]", part))
    return '#define LITTLE 0\n#include "patch_engine.h"\n' + FT_HOST + part + MAIN.replace("SWAPS", swaps)


# The whole module: its rules, init_module() and cleanup_module(), with the kernel's side left out.
WHOLE = r"""
#include "patch_engine.h"
unsigned long wlan_base, wlan_size;
SAE
#define printk(...) 0
static int mg_start(void) { return 1; }
static void mg_stop(void) { }
static int lw_start(void) { return 0; }
static void lw_stop(void) { }
static unsigned long guest_page = 1;
static int gp_start(void) { return 0; }
static void gp_stop(void) { }
"""


def source(arch):
    with open(os.path.join(HERE, "..", "..", "src", arch, "wlanpatch.c")) as fh:
        return fh.read()


def whole_source(arch):
    text = source(arch)
    part = re.sub(r"/\* ---- code: ft-sae.*?(?=/\* ---- rules: sae)", lambda m: FT_HOST, text, flags=re.S)
    part = part[re.search(r"/\* ---- rules?: ", part).start():].replace("static const struct edit ", "static struct edit ")
    swaps = "\n    ".join("to_target(%s, sizeof(%s) / sizeof(%s[0]));" % (n, n, n)
                          for n in re.findall(r"static struct edit (\w+)\[\]", part))
    main = MAIN.replace("SWAPS", swaps).replace("argc != 4", "argc < 4")
    main = main.replace("rc = sae_apply((unsigned long)d, (unsigned long)n, &t);",
                        "wlan_base = (unsigned long)d; wlan_size = n; t = (struct mp_tally){ 0 };\n"
                        "    if (argc > 4) sae = strtoul(argv[4], 0, 0);\n    if (argc > 5) stuck = atoi(argv[5]);\n"
                        "    rc = init_module();")
    main = main.replace("sae_revert();\n    save", "cleanup_module();\n    save")
    # no initial value: off
    declared = re.search(r"^unsigned long sae;", text, re.M).group(0) if arch == "mips" else "static unsigned long sae;"
    return "#define LITTLE %d\n" % (arch == "arm") + WHOLE.replace("SAE", declared) + part + main


@unittest.skipUnless(CC, "no host C compiler")
class SaeModule(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="sae-module-")
        src = os.path.join(cls.dir, "h.c")
        with open(src, "w") as fh:
            fh.write(harness_source())
        cls.exe = os.path.join(cls.dir, "h")
        subprocess.run([CC, "-O2", "-w", "-I", COMMON, "-o", cls.exe, src], check=True)
        cls.modules = {}
        for arch in ("mips", "ppc", "arm", "open"):
            text = whole_source("mips" if arch == "open" else arch)
            if arch == "open":
                text, n = re.subn(r"(msk_sae_rodata\[24\] = \{\s*1,\s*1,\s*1,\s*)1", r"\g<1>0", text)
                assert n == 1
            with open(src, "w") as fh:
                fh.write(text)
            cls.modules[arch] = os.path.join(cls.dir, arch)
            subprocess.run([CC, "-O2", "-w", "-I", COMMON, "-o", cls.modules[arch], src], check=True)
        cls.whole = cls.modules["mips"]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir)

    def load(self, image, *how):
        """(sae_apply's return and tally, its writes, sae_revert's writes, the
        image after each)"""
        paths = [os.path.join(self.dir, n) for n in ("in", "patched", "reverted")]
        with open(paths[0], "wb") as fh:
            fh.write(image)
        out = subprocess.run(list(how[:1] or [self.exe]) + paths + list(how[1:]), check=True, capture_output=True, text=True).stdout.split("\n")
        result, writes, back, seen = None, [], [], None
        seen = writes
        for line in out:
            f = line.split()
            if f[:1] == ["write"]:
                seen.append((int(f[1]), int(f[2], 16)))
            elif f[:1] == ["apply"]:
                result = tuple(int(x) for x in f[1:])
            elif f[:1] == ["revert"]:
                seen = back
        after = []
        for p in paths[1:]:
            with open(p, "rb") as fh:
                after.append(fh.read())
        return result, writes, back, after[0], after[1]

    def assert_applied(self, image, what):
        result, writes, back, patched, reverted = self.load(image)
        self.assertEqual(result, (1, 3, 7, 0, 0), what)          # rc matched written already failed
        self.assertEqual(len(writes), 7, what)
        want = bytearray(image)
        stock = {}
        for at, word in writes:
            stock[at] = struct.unpack_from(">I", image, at)[0]
            struct.pack_into(">I", want, at, word)
        self.assertEqual(patched, bytes(want), what + ": only the seven words differ")
        self.assertEqual(back, [(at, stock[at]) for at, _ in reversed(writes)], what + ": put back in reverse")
        self.assertEqual(reverted, image, what + ": stock bytes again")
        return writes

    def assert_untouched(self, image, what):
        result, writes, back, patched, reverted = self.load(image)
        self.assertEqual(result, (0, 0, 0, 0, 0), what)
        self.assertEqual((writes, back), ([], []), what)
        self.assertEqual(patched, image, what)
        self.assertEqual(reverted, image, what)

    def assert_off_by_default(self, image, what):
        """insmod without sae=1 leaves the seven words as the vendor made them; with it the same module writes them"""
        seven = [at for at, _ in self.assert_applied(image, what)]
        for how, written in (((self.whole,), []), ((self.whole, "0"), []), ((self.whole, "1"), seven)):
            _, writes, _, patched, reverted = self.load(image, *how)
            self.assertEqual([at for at, _ in writes if at in seven], written, "%s %s" % (what, how[1:]))
            for at in seven:
                self.assertEqual(patched[at:at + 4] != image[at:at + 4], bool(written), "%s %s 0x%x" % (what, how[1:], at))
            self.assertEqual(reverted, image, what)

    def assert_roams(self, image, build, what):
        """With sae=1 the 802.11r sites are written after the seven words, and put back"""
        want = bytearray(self.load(image)[3])
        order = []
        ft = rules.FT_9123 if build == "9.12.3" else rules.FT_2007 if build == "200.7" else rules.FT_1012
        for rule, code in ft:
            start = rule.find(image)
            self.assertIsNotNone(start, "%s %s" % (what, rule.name))
            for off, stock, word in rules.ft_words(rule, None if code is None else FT_AT[code]):
                have = struct.unpack_from(">I", image, start + off)[0]
                self.assertTrue(have == stock or have >> 16 == stock >> 16 and rule.name == "ft-sae-beacon", "%s %s+%d" % (what, rule.name, off))
                struct.pack_into(">I", want, start + off, word)
                order.append((start + off, word))
        _, writes, back, patched, reverted = self.load(image, self.whole, "1")
        self.assertEqual(writes[-len(order):], order, what)
        self.assertEqual(back[:len(order)], [(at, struct.unpack_from(">I", image, at)[0]) for at, _ in reversed(order)], what)
        for at, _ in self.load(image, self.whole, "0")[1]:              # the fixes beside WPA3
            want[at:at + 4] = patched[at:at + 4]
        self.assertEqual(patched, bytes(want), what)
        self.assertEqual(reverted, image, what)
        return [at for at, _ in order]

    # ---- made-up images ----------------------------------------------------

    @staticmethod
    def image(*sites):
        return b"\xff" * 64 + b"".join(s + b"\xff" * 64 for s in sites)

    def builds(self):
        return [("10.1.2 s2", rules.RECV[0], rules.PARSE), ("10.1.2 s1", rules.RECV[1], rules.PARSE),
                ("9.12.3", rules.RECV_9123, rules.PARSE_9123),
                ("200.7 s2", rules.RECV[0], rules.PARSE_2007)]

    def test_each_build_is_applied_in_its_own_order(self):
        for name, recv, parse in self.builds():
            image = self.image(recv.sig, rules.RODATA.sig, parse.sig)
            writes = self.assert_applied(image, name)
            start = image.find(recv.sig)
            self.assertEqual([at - start for at, _ in writes[:5]], [o for o, _, _ in recv.edits], name)
        self.assertEqual([o for o, _, _ in rules.RECV_9123.edits], [16, 8, 0, 4, 12])

    def test_the_module_leaves_them_alone_without_sae_1(self):
        for name, recv, parse in self.builds():
            self.assert_off_by_default(self.image(recv.sig, rules.RODATA.sig, parse.sig), name)

    @staticmethod
    def other_sites(arch):
        """One stock window for each rule beside the WPA3 ones that can be on a driver together, and their number of words"""
        text, order = re.sub(r"/\*.*?\*/", "", source(arch), flags=re.S), "<I" if arch == "arm" else ">I"
        sites, words = [], 0
        for sig, edit in re.findall(r'\{ "(?:mesh-vlan-rx(?:-zd)?|mcs-htcap-\w)",\s*(\w+),\s*\w+,\s*sizeof\(\w+\),\s*(\w+),', text):
            raw = re.search(r"static const u8 %s\[\d+\] = \{(.*?)\};" % sig, text, re.S).group(1)
            site = bytearray(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", raw))
            for off, stock in re.findall(r"\{ (\d+), (0x[0-9a-f]+)u,",
                                         re.search(r"static const struct edit %s\[\] = \{(.*?)\};" % edit, text, re.S).group(1)):
                struct.pack_into(order, site, int(off), int(stock, 16))
                words += 1
            sites.append(bytes(site))
        return sites, words

    def test_the_record_of_written_words_holds_every_rule_of_a_module(self):
        """One word more than MP_WRITES would make every load fail."""
        with open(os.path.join(COMMON, "patch_engine.h")) as fh:
            room = int(re.search(r"#define MP_WRITES (\d+)", fh.read()).group(1))
        for arch, rules_of in (("mips", 4), ("ppc", 2), ("arm", 2)):
            text = re.sub(r"/\*.*?\*/", "", source(arch), flags=re.S)
            table = re.search(r"static const struct rule rules\[\] = \{(.*?)\n\};", text, re.S).group(1)
            entries = re.findall(r"(\w+),\s*(\d+)\s*\}", table)
            self.assertEqual((len(entries), table.count('"') // 2), (rules_of, rules_of), arch)
            for edit, n in entries:
                body = re.search(r"static const struct edit %s\[\] = \{(.*?)\n\};" % edit, text, re.S).group(1)
                self.assertEqual(body.count("{"), int(n), "%s %s" % (arch, edit))
            self.assertLessEqual(sum(int(n) for _, n in entries), room, arch)

    def test_a_load_that_fails_leaves_every_word_as_it_was(self):
        """The kernel calls no cleanup for a module whose init failed."""
        for arch, count in (("mips", 4), ("ppc", 3), ("arm", 1)):
            sites, words = self.other_sites(arch)
            self.assertEqual(words, count, arch)
            images = [("without WPA3", self.image(*sites), "0", words)]
            if arch == "mips":
                images += [(name, self.image(*sites, recv.sig, rules.RODATA.sig, parse.sig), "1", words + 7)
                           for name, recv, parse in self.builds()]
            for name, image, sae, total in images:
                result, writes, _, patched, _ = self.load(image, self.modules[arch], sae)
                self.assertEqual((result[0], len(writes)), (0, total), "%s %s" % (arch, name))
                self.assertNotEqual(patched, image)
                for stuck in range(1, total + 1):
                    what = "%s %s: write %d does not take" % (arch, name, stuck)
                    result, _, _, patched, _ = self.load(image, self.modules[arch], sae, str(stuck))
                    self.assertEqual(result[0], -5, what)
                    self.assertEqual(patched, image, what)

    def test_a_wrong_wpa3_word_leaves_wpa3_out_and_the_other_fixes_in(self):
        """The signatures hold the WPA3 words in full, so a place with another word is not found."""
        sites, words = self.other_sites("mips")
        for name, recv, parse in self.builds():
            stock = self.image(*sites, recv.sig, rules.RODATA.sig, parse.sig)
            for rule in (recv, rules.RODATA, parse):
                for off, _, _ in rule.edits:
                    image = bytearray(stock)
                    image[image.find(rule.sig) + off + 3] ^= 0x55
                    result, writes, _, _, _ = self.load(bytes(image), self.whole, "1")
                    self.assertEqual((result[0], len(writes)), (0, words), "%s %s +%d" % (name, rule.name, off))

    def test_a_refused_wpa3_patch_takes_the_other_fixes_back_too(self):
        """With a signature that leaves a byte of its word open, as those of the other fixes do; no WPA3 rule has one today."""
        sites, words = self.other_sites("mips")
        for name, recv, parse in self.builds():
            image = bytearray(self.image(*sites, recv.sig, rules.RODATA.sig, parse.sig))
            image[image.find(rules.RODATA.sig) + rules.RODATA.edits[0][0] + 3] ^= 0x55
            result, writes, _, patched, _ = self.load(bytes(image), self.modules["open"], "1")
            self.assertEqual((result[0], len(writes)), (-5, 2 * words), name)
            self.assertEqual(patched, bytes(image), name)

    def test_802_11r_for_wpa3(self):
        for name, recv, parse in self.builds():
            build = name.split()[0]
            ft = [r.sig for r, _ in (rules.FT_9123 if build == "9.12.3" else rules.FT_2007 if build == "200.7" else rules.FT_1012)]
            seven = [recv.sig, rules.RODATA.sig, parse.sig]
            image = self.image(*seven, *ft)
            at = self.assert_roams(image, build, name)
            for stuck in range(8, 8 + len(at)):                         # a word that does not take: WPA3 stays, 802.11r goes
                result, _, _, patched, reverted = self.load(image, self.whole, "1", str(stuck))
                self.assertEqual((result[0], patched, reverted), (0, self.load(image)[3], image), "%s %d" % (name, stuck))
            incomplete = [seven + ft[:i] + ft[i + 1:] for i in range(len(ft))] + [seven + ft + ft[:1]]
            for places in incomplete:
                image = self.image(*places)
                self.assertEqual(self.load(image, self.whole, "1")[3], self.load(image)[3], name)
            image = self.image(*seven[1:], *ft)                         # no WPA3, no 802.11r for it
            self.assertEqual(self.load(image, self.whole, "1")[3], image, name)

    def test_mixed_and_incomplete_places_are_refused(self):
        r1, r912 = rules.RECV[1].sig, rules.RECV_9123.sig
        p1, p912, p2007 = rules.PARSE.sig, rules.PARSE_9123.sig, rules.PARSE_2007.sig
        ro = rules.RODATA.sig
        for what, sites in (
                ("10.1.2 receive with 9.12.3 parse", (r1, ro, p912)),
                ("9.12.3 receive with 10.1.2 parse", (r912, ro, p1)),
                ("s2 receive with 9.12.3 parse", (rules.RECV[0].sig, ro, p912)),
                ("s1 receive with 200.7 parse", (r1, ro, p2007)),
                ("10.1.2 parse with 200.7 parse", (rules.RECV[0].sig, ro, p1, p2007)),
                ("both receives", (r1, r912, ro, p912)),
                ("both parses", (r912, ro, p1, p912)),
                ("both builds whole", (r1, p1, ro, r912, p912)),
                ("9.12.3 receive twice", (r912, r912, ro, p912)),
                ("no rodata", (r912, p912)),
                ("no parse", (r912, ro)),
                ("no receive", (ro, p912))):
            self.assert_untouched(self.image(*sites), what)

    # ---- the vendor drivers ------------------------------------------------

    def test_vendor_drivers(self):
        paths = [p for p in os.environ.get("SAE_DRIVERS", "").split(":") if p]
        if not paths:
            self.skipTest("SAE_DRIVERS is not set")
        for path in paths:
            with open(path, "rb") as fh:
                image = fh.read()
            sha = hashlib.sha256(image).hexdigest()[:12]
            self.assertTrue(sha in PATCHABLE or sha in INERT, "unknown driver %s %s" % (sha, path))
            what = PATCHABLE.get(sha) or INERT[sha]
            if sha in INERT:
                self.assert_untouched(image, what)
                sys.stderr.write("\n  %s %s: nothing written" % (sha, what))
                continue
            writes = self.assert_applied(image, what)
            self.assert_off_by_default(image, what)
            if what.startswith("9.12.3"):
                self.assertEqual([(at, struct.unpack_from(">I", image, at)[0], word) for at, word in writes], SITES_9123)
            roams = self.assert_roams(image, "200.7" if "200.7" in what else what.split()[0], what)
            sys.stderr.write("\n  %s %s: 802.11r at %s" % (sha, what, " ".join("0x%x" % at for at in roams)))
            sys.stderr.write("\n  %s %s: 7 written at %s, none without sae=1, stock after revert" % (
                sha, what, " ".join("0x%x" % at for at, _ in writes)))
        sys.stderr.write("\n")


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]])
