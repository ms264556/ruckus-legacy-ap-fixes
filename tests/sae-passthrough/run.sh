#!/bin/sh
#
# run.sh - runs the vendor receive code around the sae-passthrough site under
# Unicorn, as shipped and with the rules of src/<arch>/wlanpatch.c applied.
#
# Usage: tests/sae-passthrough/run.sh [--table]
# SAE_DRIVERS=a/wlan.ko:b/wlan.ko runs the module's own apply and revert over
# vendor drivers as well (test_sae_module.py; needs a host C compiler).
# The vendor code itself is not in the repository: SAE_FIXTURES names the folder
# with what extract.py cut from the drivers (default: fixtures/ beside this file).
# Without it the tests that need it are skipped.
# test_ft_sae_ppc.py: SAE_DRIVERS_PPC=10.3.1=a/wlan.ko:3.6.2=b/wlan.ko runs the PowerPC module over vendor drivers.
# test_sae_ft.py assembles the module's own routines: it needs binutils-mips-linux-gnu.
# Needs python3 with the unicorn module (apt: python3-unicorn, or pip: unicorn).
# Without it a virtual environment is made for this run and unicorn installed in it.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PY=python3
if ! $PY -c 'import unicorn' 2>/dev/null; then
    VENV=$(mktemp -d)
    trap 'rm -rf "$VENV"' EXIT
    python3 -m venv "$VENV"
    "$VENV/bin/pip" install --quiet 'unicorn>=2,<3'
    PY="$VENV/bin/python3"
fi
$PY "$HERE/test_sae_passthrough.py" "$@"
$PY "$HERE/test_sae_rsn.py" "$@"
$PY "$HERE/test_sae_rule.py" "$@"
$PY "$HERE/test_sae_ft.py"
$PY "$HERE/test_sae_module.py"
$PY "$HERE/test_ft_sae_ppc.py"
