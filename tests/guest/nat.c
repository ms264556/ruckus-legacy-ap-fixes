// SPDX-License-Identifier: MIT
/*
 * nat.c - tests of rmc-nat.c, built with the address and undefined-behaviour sanitizers. Every buffer handed over has
 * exactly the length stated, on the heap, so that a read or write past its end is seen.
 *
 * Usage: nat [random packets] [seed]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rmc-nat.h"

static struct gn_table T;
static int failed, passed;

#define CHECK(what, cond) do { if (cond) passed++; else { failed++; printf("FAIL line %d: %s\n", __LINE__, what); } } while (0)

static const uint8_t bssid[6] = { 2, 0, 0, 0, 0, 0xaa }, mac_a[6] = { 2, 0, 0, 0, 1, 1 };

static void w16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void w32(uint8_t *p, uint32_t v) { w16(p, v >> 16); w16(p + 2, v & 0xffff); }
static uint32_t r16(const uint8_t *p) { return (uint32_t)(p[0] << 8 | p[1]); }
static uint32_t r32(const uint8_t *p) { return r16(p) << 16 | r16(p + 2); }

static uint32_t sum(const uint8_t *p, size_t n, uint32_t s)
{
    size_t i;

    for (i = 0; i < n; i++)
        s += i & 1 ? p[i] : (uint32_t)p[i] << 8;
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return s;
}

static uint32_t tcp_sum(const uint8_t *ip) { size_t n = r16(ip + 2) - 20; return sum(ip + 20, n, sum(ip + 12, 8, 6 + (uint32_t)n)); }

static void seal(uint8_t *ip)
{
    w16(ip + 10, 0);
    w16(ip + 10, ~sum(ip, 20, 0) & 0xffff);
    w16(ip + 36, 0);
    w16(ip + 36, ~tcp_sum(ip) & 0xffff);
}

/* An IPv4 TCP packet with correct checksums. */
static size_t packet(uint8_t *ip, uint32_t src, unsigned sport, uint32_t dst, unsigned dport, int flags, const char *data)
{
    size_t n = 40 + strlen(data);

    memset(ip, 0, 40);
    ip[0] = 0x45;
    w16(ip + 2, (unsigned)n);
    ip[8] = 5;
    ip[9] = 6;
    w32(ip + 12, src);
    w32(ip + 16, dst);
    w16(ip + 20, sport);
    w16(ip + 22, dport);
    ip[32] = 0x50;
    ip[33] = (uint8_t)flags;
    memcpy(ip + 40, data, n - 40);
    seal(ip);
    return n;
}

static size_t frame(uint8_t *f, const uint8_t mac[6], uint32_t src, unsigned sport, uint32_t dst, int flags, const char *data)
{
    memcpy(f, bssid, 6);
    memcpy(f + 6, mac, 6);
    w16(f + 12, GN_ETHERTYPE);
    return 14 + packet(f + 14, src, sport, dst, 80, flags, data);
}

/* Both directions through buffers of the exact length. */
static size_t in(int64_t now, const uint8_t *f, size_t n, uint8_t *out)
{
    uint8_t *a = malloc(n ? n : 1), *b = malloc(GN_PACKET_MAX);
    size_t r;

    memcpy(a, f, n);
    r = gn_from_guest(&T, now, a, n, b);
    memcpy(out, b, r);
    free(a);
    free(b);
    return r;
}

static size_t back(int64_t now, const uint8_t *p, size_t n, uint8_t *out)
{
    uint8_t *a = malloc(n ? n : 1), *b = malloc(GN_FRAME_MAX);
    size_t r;

    memcpy(a, p, n);
    r = gn_to_guest(&T, now, a, n, b);
    memcpy(out, b, r);
    free(a);
    free(b);
    return r;
}

/* What must hold for every packet that gets through, whatever was sent. */
static int to_portal_only(const uint8_t *p, size_t n)
{
    uint32_t src = r32(p + 12);

    return n >= 40 && n <= GN_PACKET_MAX && p[0] == 0x45 && r16(p + 2) == n && p[9] == 6 && r16(p + 6) == 0x4000
        && sum(p, 20, 0) == 0xffff && r32(p + 16) == GN_SERVER && r16(p + 22) == GN_PORT
        && src >= GN_FIRST && src < GN_FIRST + GN_GUESTS;
}

static int table_sound(void)
{
    int i, j;

    for (i = 0; i < GN_GUESTS; i++)
        for (j = i + 1; j < GN_GUESTS; j++)
            if (T.guests[i].used && T.guests[j].used && !memcmp(T.guests[i].mac, T.guests[j].mac, 6))
                return 0;
    return 1;
}

static void known_packets(void)
{
    uint8_t f[4096], g[4096], p[4096], q[4096];
    uint8_t mac[6] = { 2, 0, 0, 0, 9, 0 };
    size_t n, m, i;
    int k;

    n = frame(f, mac_a, 0x0a5f0005, 40000, 0x5db8d822, 0x02, "");
    m = in(1000, f, n, p);
    CHECK("a request reaches the portal", m == 40 && to_portal_only(p, m) && r16(p + 20) == 40000 && tcp_sum(p) == 0xffff);
    CHECK("its guest is known by the stand-in address", gn_by_address(&T, r32(p + 12)) && !memcmp(gn_by_address(&T, r32(p + 12))->mac, mac_a, 6));
    CHECK("no other address is", !gn_by_address(&T, r32(p + 12) + 1) && !gn_by_address(&T, GN_SERVER) && !gn_by_address(&T, 0));

    n = packet(q, GN_SERVER, GN_PORT, r32(p + 12), 40000, 0x12, "answer");
    m = back(1000, q, n, g);
    CHECK("the answer goes to the guest from whom it asked", m == n + 14 && !memcmp(g, mac_a, 6) && !memcmp(g + 6, bssid, 6)
          && r16(g + 12) == 0x0800 && r32(g + 26) == 0x5db8d822 && r16(g + 34) == 80 && r32(g + 30) == 0x0a5f0005
          && r16(g + 36) == 40000 && sum(g + 14, 20, 0) == 0xffff && tcp_sum(g + 14) == 0xffff && !memcmp(g + 54, "answer", 6));
    n = packet(q, GN_SERVER, GN_PORT, r32(p + 12), 40001, 0x12, "");
    CHECK("not to a port that did not ask", !back(1000, q, n, g));
    n = packet(q, GN_SERVER, 22, r32(p + 12), 40000, 0x12, "");
    CHECK("not from another port", !back(1000, q, n, g));
    n = packet(q, 0x0a5f0001, GN_PORT, r32(p + 12), 40000, 0x12, "");
    CHECK("not from another address", !back(1000, q, n, g));
    n = packet(q, GN_SERVER, GN_PORT, r32(p + 12) + 1, 40000, 0x12, "");
    CHECK("not to a place nobody has", !back(1000, q, n, g));

    n = frame(f, mac_a, 0x0a5f0005, 40000, 0x5db8d822, 0x18, "GET / HTTP/1.1\r\n\r\n");
    m = in(1001, f, n, p);
    CHECK("data follows", m == n - 14 && to_portal_only(p, m) && !memcmp(p + 40, "GET /", 5) && tcp_sum(p) == 0xffff);
    memset(f + n, 0xee, 6);
    CHECK("padding is cut off", in(1001, f, n + 6, p) == m);
    f[n - 1] ^= 1;
    CHECK("a wrong checksum stays wrong", in(1001, f, n, p) == m && tcp_sum(p) != 0xffff);
    n = frame(f, mac_a, 0x0a5f0005, 40000, 0x5db8d823, 0x10, "");
    CHECK("no data to an address it did not ask", !in(1001, f, n, p));
    n = frame(f, mac_a, 0x0a5f0006, 40000, 0x5db8d822, 0x10, "");
    CHECK("nor from another address", !in(1001, f, n, p));
    n = frame(f, mac_a, 0x0a5f0005, 40002, 0x5db8d822, 0x10, "");
    CHECK("nor without a start", !in(1001, f, n, p));
    n = frame(f, mac, 0x0a5f0009, 40002, 0x5db8d822, 0x10, "");
    CHECK("nor from a guest who did not start", !in(1001, f, n, p));
    n = frame(f, mac_a, 0x0a5f0005, 40000, 0x01010101, 0x02, "");
    CHECK("the same port may ask another address", in(1002, f, n, p) == 40 && T.guests[0].conns[0].asked == 0x01010101);

#define BROKEN(what, change) do { n = frame(f, mac_a, 0x0a5f0005, 41000, 0x5db8d822, 0x02, "abcd"); change; \
                                  CHECK(what, !in(1003, f, n, p)); } while (0)
    for (i = 0; i < 58; i++) {
        n = frame(f, mac_a, 0x0a5f0005, 41000, 0x5db8d822, 0x02, "abcd");
        CHECK("a frame cut short", !in(1003, f, i, p));
    }
    BROKEN("IP options", (f[14] = 0x46, seal(f + 14)));
    BROKEN("IPv6", (f[14] = 0x65, seal(f + 14)));
    BROKEN("a first fragment", (w16(f + 20, 0x2000), seal(f + 14)));
    BROKEN("a later fragment", (w16(f + 20, 1), seal(f + 14)));
    BROKEN("a length under the headers", (w16(f + 16, 39), w16(f + 24, 0), w16(f + 24, ~sum(f + 14, 20, 0) & 0xffff)));
    BROKEN("a length over the frame", (w16(f + 16, 45), w16(f + 24, 0), w16(f + 24, ~sum(f + 14, 20, 0) & 0xffff)));
    BROKEN("a TCP header under 20 bytes", (f[46] = 0x40, seal(f + 14)));
    BROKEN("a TCP header over the packet", (f[46] = 0xf0, seal(f + 14)));
    BROKEN("UDP", (f[23] = 17, seal(f + 14)));
    BROKEN("another port", (w16(f + 36, 81), seal(f + 14)));
    BROKEN("port 0", (w16(f + 34, 0), seal(f + 14)));
    BROKEN("a wrong header checksum", f[24] ^= 1);
    BROKEN("another EtherType", w16(f + 12, 0x0800));
    BROKEN("a group as the sender", f[6] |= 1);
    BROKEN("the AP itself as the sender", (w32(f + 26, 0x7f000001), seal(f + 14)));
    BROKEN("the portal as the sender", (w32(f + 26, GN_SERVER), seal(f + 14)));
    BROKEN("a stand-in address as the sender", (w32(f + 26, GN_FIRST), seal(f + 14)));
    BROKEN("no sender", (w32(f + 26, 0), seal(f + 14)));
    BROKEN("the portal as the target", (w32(f + 30, GN_SERVER), seal(f + 14)));
    BROKEN("a multicast target", (w32(f + 30, 0xe0000001), seal(f + 14)));
    BROKEN("SYN with FIN", (f[47] = 0x03, seal(f + 14)));
    BROKEN("SYN with RST", (f[47] = 0x06, seal(f + 14)));

    /* One guest pushes out only its own connections, the oldest first. */
    memset(&T, 0, sizeof(T));
    n = frame(f, mac_a, 0x0a5f0005, 40000, 0x5db8d822, 0x02, "");
    CHECK("the first guest", in(0, f, n, p) == 40);
    for (k = 0; k < 3 * GN_CONNS; k++) {
        n = frame(f, mac, 0x0a5f0009, (unsigned)(50000 + k), 0x5db8d822, 0x02, "");
        in(k + 1, f, n, p);
    }
    n = frame(f, mac_a, 0x0a5f0005, 40000, 0x5db8d822, 0x10, "");
    CHECK("another guest's many connections leave the first's alone", in(100, f, n, p) == 40);
    n = frame(f, mac, 0x0a5f0009, 50000 + 2 * GN_CONNS - 1, 0x5db8d822, 0x10, "");
    CHECK("its own oldest is gone", !in(100, f, n, p));
    n = frame(f, mac, 0x0a5f0009, 50000 + 2 * GN_CONNS, 0x5db8d822, 0x10, "");
    CHECK("its newest are there", in(100, f, n, p) == 40);

    /* A full table turns newcomers away until someone was quiet long enough. */
    memset(&T, 0, sizeof(T));
    for (k = 0; k < GN_GUESTS; k++) {
        mac[5] = (uint8_t)k;
        n = frame(f, mac, 0x0a5f0100 + (uint32_t)k, 40000, 0x5db8d822, 0x02, "");
        CHECK("room for a guest", in(k, f, n, p) == 40 && r32(p + 12) == GN_FIRST + (uint32_t)k);
    }
    n = frame(f, mac_a, 0x0a5f0005, 40000, 0x5db8d822, 0x02, "");
    CHECK("a full table", !in(GN_IDLE_MS - 1, f, n, p));
    CHECK("the quietest makes room", in(GN_IDLE_MS + 1, f, n, p) == 40 && r32(p + 12) == GN_FIRST);
    CHECK("and is known no more", !memcmp(gn_by_address(&T, GN_FIRST)->mac, mac_a, 6) && table_sound());
}

static uint32_t state;
static uint32_t rnd(uint32_t n) { state ^= state << 13; state ^= state >> 17; state ^= state << 5; return state % n; }

/* Whether a guest with the frame's MAC did ask from its address and port for the address the frame comes from. */
static int asked(const uint8_t *g)
{
    int i, j;

    for (i = 0; i < GN_GUESTS; i++)
        for (j = 0; j < GN_CONNS; j++) {
            const struct gn_conn *c = &T.guests[i].conns[j];

            if (T.guests[i].used && !memcmp(T.guests[i].mac, g, 6) && c->guest && c->guest == r32(g + 30)
                && c->port == r16(g + 36) && c->asked == r32(g + 26))
                return 1;
        }
    return 0;
}

/* seal() for a packet whose stated length may be wrong. */
static void seal_within(uint8_t *ip, size_t n)
{
    if (r16(ip + 2) >= 40 && r16(ip + 2) <= n)
        seal(ip);
}

/* Random packets, and good ones with random changes, in both directions. */
static void random_packets(long count, uint32_t seed)
{
    static const uint8_t flags[] = { 0x02, 0x02, 0x10, 0x18, 0x11, 0x04, 0x12, 0xff };
    static uint8_t f[4096], p[4096], g[4096];
    long i, through = 0, answered = 0, bad = 0;
    int64_t now = 0;

    memset(&T, 0, sizeof(T));
    state = seed ? seed : 1;
    for (i = 0; i < count; i++) {
        uint8_t mac[6] = { 2, 0, 0, 0, 0, (uint8_t)rnd(200) };
        size_t n, m, k;

        now += rnd(1000);
        if (rnd(4) == 0) {
            n = rnd(1700);
            for (k = 0; k < n; k++)
                f[k] = (uint8_t)rnd(256);
        } else {
            n = frame(f, mac, 0x0a5f0000 + rnd(4), 40000 + rnd(24), 0x5db8d820 + rnd(3), flags[rnd(8)], rnd(2) ? "GET /" : "");
            if (rnd(3) == 0) {
                n += rnd(1700);            /* a longer packet of what the buffer held */
                w16(f + 16, (unsigned)(n - 14 + rnd(3) - 1));
            }
            if (rnd(2))
                seal_within(f + 14, n - 14);
            for (k = rnd(4); k; k--)
                f[rnd((uint32_t)n)] = (uint8_t)rnd(256);
            if (rnd(2)) {
                w16(f + 24, 0);
                w16(f + 24, ~sum(f + 14, 20, 0) & 0xffff);
            }
            if (rnd(8) == 0)
                n = rnd((uint32_t)n + 1);
        }
        m = in(now, f, n, p);
        if (m) {
            through++;
            bad += !to_portal_only(p, m) || m > n - 14;
        }
        /* And back: the portal's answer to a random place and port, with random changes. */
        n = packet(p, GN_SERVER, GN_PORT, GN_FIRST - 2 + rnd(GN_GUESTS + 4), 40000 + rnd(24), 0x18, "HTTP/1.1 200 OK");
        for (k = rnd(3) ? 0 : 1 + rnd(3); k; k--)
            p[rnd((uint32_t)n)] = (uint8_t)rnd(256);
        if (rnd(2)) {
            w16(p + 10, 0);
            w16(p + 10, ~sum(p, 20, 0) & 0xffff);
        }
        if (rnd(8) == 0)
            n = rnd((uint32_t)n + 1);
        m = back(now, p, n, g);
        if (m) {
            answered++;
            bad += m > n + 14 || r16(g + 12) != 0x0800 || r16(g + 34) != 80 || sum(g + 14, 20, 0) != 0xffff || !asked(g);
        }
        if (i % 1000 == 0)
            bad += !table_sound();
    }
    printf("%ld random packets each way (seed %u): %ld to the portal, %ld back to guests, %ld wrong\n",
           count, seed, through, answered, bad);
    CHECK("random packets", !bad && through > count / 100 && answered > count / 100);
}

int main(int argc, char **argv)
{
    known_packets();
    random_packets(argc > 1 ? atol(argv[1]) : 300000, argc > 2 ? (uint32_t)strtoul(argv[2], NULL, 0) : 0x9123);
    printf("nat: %d passed, %d failed\n", passed, failed);
    return failed != 0;
}
