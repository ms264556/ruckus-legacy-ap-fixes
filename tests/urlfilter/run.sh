#!/bin/sh
#
# run.sh - tests that rmc-urlfilter answers a lookup with the length each firmware's librsm takes
# (rsm_urlfilter_get_category drops any other), and that it takes a new filter at SIGUSR1, on a Linux build host.
#
# Usage: tests/urlfilter/run.sh
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC=$HERE/../../src/urlfilter
WORK=$(mktemp -d)
agent=
trap '[ -z "$agent" ] || kill "$agent" 2>/dev/null; rm -rf "$WORK"' EXIT

${CC:-cc} -std=c11 -D_DEFAULT_SOURCE -DVERSION_FILE="\"$WORK/version\"" -Os -Wall -Wextra -Werror -o "$WORK/urlfilter" \
    "$SRC/rmc-urlfilter.c" "$SRC/rmc-filter.c" -lpthread

echo "listed.example" > "$WORK/list"
echo "0 $WORK/list" > "$WORK/sources"
"$WORK/urlfilter" -B "$WORK/sources" -o "$WORK/filter.bin" -w "$WORK" > /dev/null

failed=0
# try <text of /etc/version> <-x for a request of 6.x and 7.x, or ""> <length of the reply> <context: echoed|absent>
try() {
    echo "$1" > "$WORK/version"
    # Nothing listens at the address: the answer is from the filter file.
    "$WORK/urlfilter" -f -s "$WORK/sock" -p "$WORK/pid" -a 127.0.0.1:9 -d "$WORK" 2>/dev/null &
    agent=$!
    n=0
    while [ ! -S "$WORK/sock" ] && [ $n -lt 50 ]; do sleep 0.1; n=$((n + 1)); done
    answer=$("$WORK/urlfilter" -q listed.example $2 -s "$WORK/sock" 2>&1 || true)
    kill "$agent"; wait "$agent" 2>/dev/null || true
    agent=
    rm -f "$WORK/sock"
    case "$answer" in
    "$3 bytes: type 1 "*" confidence 99 context $4") echo "ok   $1: $3 bytes" ;;
    *) echo "FAIL $1: wanted $3 bytes, context $4: $answer"; failed=1 ;;
    esac
}

try "3.6.2.0.795"                      "" 148 echoed
try "5.1.1.0.2150"                     "" 212 absent
try "7.2.0.0.5111"                     -x 224 absent
try "10.1.2.0.318 based on //depot/x"  "" 148 absent
try "10.3.1.0.45"                      "" 212 absent
try "10.5.1.0.282"                     "" 212 absent
try "200.15.6.212.27"                  "" 212 absent

# A filter put in place of its own, then one from the controller: each at SIGUSR1, by the same process.
mkdir "$WORK/www" "$WORK/d"
cp "$WORK/filter.bin" "$WORK/d/filter.bin"
for n in put fetched; do
    printf 'listed.example\n%s.example\n' $n > "$WORK/list"
    "$WORK/urlfilter" -B "$WORK/sources" -o "$WORK/$n.bin" -w "$WORK" > /dev/null
done
echo 7.2.0 > "$WORK/version"
cat > "$WORK/serve.py" <<'P'
import http.server, os, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = sys.argv[1] + "/filter"
        if not self.path.startswith("/rmc-filter") or not os.path.exists(path): self.send_error(304 if "filter" in self.path else 500); return
        b = open(path, "rb").read()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", 0), H)
open(sys.argv[1] + "/port", "w").write(str(s.server_port))
s.serve_forever()
P
python3 "$WORK/serve.py" "$WORK/www" & server=$!
trap 'kill $server $agent 2>/dev/null; rm -rf "$WORK"' EXIT
while [ ! -s "$WORK/www/port" ]; do sleep 0.1; done
"$WORK/urlfilter" -f -s "$WORK/sock" -p "$WORK/pid" -a "127.0.0.1:$(cat "$WORK/www/port")" -d "$WORK/d" 2>/dev/null &
agent=$!
while [ ! -S "$WORK/sock" ]; do sleep 0.1; done
# listed <host> <yes|no>
listed() {
    case "$("$WORK/urlfilter" -q "$1" -x -s "$WORK/sock" 2>&1)" in *"confidence 99"*) got=yes ;; *) got=no ;; esac
    if [ $got = "$2" ] && kill -0 $agent; then echo "ok   $3"; else echo "FAIL $3: $1 listed: $got"; failed=1; fi
}
listed put.example no "before"
mv "$WORK/put.bin" "$WORK/d/filter.bin"; kill -USR1 $agent; sleep 1
listed put.example yes "a filter put in its folder is taken at SIGUSR1"
mv "$WORK/fetched.bin" "$WORK/www/filter"; kill -USR1 $agent; sleep 1
listed fetched.example yes "the controller is asked at SIGUSR1"
exit $failed
