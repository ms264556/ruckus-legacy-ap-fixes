"""Where the driver-byte fixtures are: SAE_FIXTURES, or fixtures/ beside the tests.

They hold the vendor's code, so they are not in the repository. extract.py cuts
them from a wlan.ko; without them the tests that need one are skipped.
"""
import glob
import os
import unittest

DIR = os.environ.get("SAE_FIXTURES") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def fixture_files():
    files = sorted(glob.glob(os.path.join(DIR, "*.json")))
    if not files:
        raise unittest.SkipTest("no driver fixtures in %s: cut them with extract.py" % DIR)
    return files
