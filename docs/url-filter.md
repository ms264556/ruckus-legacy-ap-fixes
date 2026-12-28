# rmc-urlfilter: web categories where the firmware has no agent

SmartZone 3.6.2 ships `avpd` with its web filter on every model, but the H500/C500
and ZF7372-family images leave out `uf_agent`, the daemon `avpd` asks for a
host's web category. `src/urlfilter/rmc-urlfilter.c` stands in for it: it
answers on `/tmp/urlfilter_evt.sock` in the 3.6 wire format and asks the
controller through the AP's SSH tunnel (`127.0.0.1:8082/rmc-category`).
`scripts/build-urlfilter.sh` builds `rmc-urlfilter-<arch>` with the same pinned
Zig and musl as iperf3. `rmc-urlfilter -q <host>` checks a running agent the way
`librsm` asks it. Proven on an H500 (3.6.2.0.759, MIPS).

## Answering without the controller

With the controller's filter file (`src/urlfilter/rmc-filter.c`: a binary fuse
filter of every listed name, about 4.6 bytes a name) the agent answers by itself.
It fetches the file through the tunnel (`/rmc-filter`) every hour, keeps it in
`/writable/rmc-content-filter` when there is room, and at `SIGUSR1` loads a file
that was put there and asks at once (up to v0.1.14 the signal ends it). When the controller has
been away for 2 days rebuilds it from the lists named in it, downloaded with
curl, in about 14 bytes of memory a name. `rmc-urlfilter -B <sources> -o <file>`
and `-L <file> <host>...` build and query a file off the AP; both builds of the
same lists are byte-identical apart from the header's time and origin. The
agent answers in each firmware's layout (3.6, 5.x, 6.x/7.x); proven on the H500
(3.6.2), R500 (5.2.2), R700 (5.1.1), R760 (7.1.1) and R560 (7.2).

## The DPI shim

Those images also run on small-memory models, and 3.6 `avpd` only turns its
DPI engine on (and with it the web filter) when `MemTotal` is above 200 000 kB:
`librsm`'s `rsm_mem_support_tm()`. `src/urlfilter/rmc-dpi-shim.c` is that one
function answering "supported", built as a libc-free `rmc-dpi-shim-<arch>.so`
and preloaded into `avpd` alone (`LD_PRELOAD=… /usr/sbin/avpd -i cif0 -D`).
The H500 (125 508 kB) then filters, with about 18 MB still free.
