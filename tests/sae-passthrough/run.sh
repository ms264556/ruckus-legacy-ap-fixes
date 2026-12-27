#!/bin/sh
#
# run.sh - runs the vendor receive code around the sae-passthrough site under
# Unicorn, as shipped and with the rules of src/<arch>/wlanpatch.c applied.
#
# Usage: tests/sae-passthrough/run.sh [--table]
# SAE_DRIVERS=a/wlan.ko:b/wlan.ko runs the module's own apply and revert over
# vendor drivers as well (test_sae_module.py; needs a host C compiler).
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
$PY "$HERE/test_sae_module.py"
