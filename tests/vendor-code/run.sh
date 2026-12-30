#!/bin/sh
#
# run.sh - scripts/check-vendor-code.py refuses code in every form it could come
# in, also when a later commit removed it, and passes a patch's own signatures.
# Needs git and python3.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CHECK=$HERE/../../scripts/check-vendor-code.py
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cd "$T"
git init -q .
git config user.name test
git config user.email test@example.invalid
failed=0

try() {     # try <pass|refuse> <what>: commits file f, removes it again, and checks the history
    git add f
    git commit -q -m "$2"
    git rm -q f
    git commit -q -m "remove it"
    if python3 "$CHECK" > out 2>&1; then got=pass; else got=refuse; fi
    if [ "$got" = "$1" ] && { [ "$got" = pass ] || grep -q '^f (' out; }; then echo "ok   $1: $2"
    else echo "FAIL $1: $2"; cat out; failed=1; fi
    git checkout -q --orphan next
    git reset -q
    git commit -q --allow-empty -m empty
    git branch -q -D work 2>/dev/null || true
    git branch -q -m work
}
gen() { python3 -c "import hashlib,sys
b=b''.join(hashlib.sha256(bytes([i])).digest() for i in range(8))
sys.stdout.write($1)" > f; }

gen "', '.join('0x%02x' % x for x in b[:64])"
try pass "a signature of 64 bytes"
gen "'\n'.join(hashlib.sha256(bytes([i])).hexdigest() + '  file%d' % i for i in range(20))"
try pass "a list of SHA-256 sums"
gen "b[:200].hex()"
try refuse "a function as a hex string"
gen "', '.join('0x%02x' % x for x in b[:200])"
try refuse "a function as bytes"
gen "', '.join('0x' + b[i:i+4].hex() for i in range(0, 200, 4)) + '\n'"
try refuse "a function as words"
gen "__import__('base64').b64encode(b[:200]).decode()"
try refuse "a function as base64"
gen "''.join('%x:\t%s\tlw\tv0,%d(a0)\n' % (0x1c408 + 4 * i, b[i:i+4].hex(), i) for i in range(40))"
try refuse "a disassembled function"
printf '\177ELF\0\1' > f
try refuse "a binary file"
exit $failed
