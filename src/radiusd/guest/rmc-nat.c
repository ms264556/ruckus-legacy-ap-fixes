// SPDX-License-Identifier: MIT
/*
 * rmc-nat.c - the address translation between guests who are not signed in and the portal on this AP, for ZoneDirector
 * 9.12.3, whose driver hands a guest's web request over as a frame (guest_page.h) and has no address of its own for it.
 *
 * Everything here comes from strangers. So the tables have a fixed size, a guest has at most GN_CONNS connections and can
 * only push out its own, and every length is checked against what was received. Only plain IPv4 TCP to port 80 passes: no
 * fragments, no IP options. The IP header is written anew, with the portal's address and port as the destination whatever
 * the guest wrote, so nothing else on the AP or behind it can be reached this way. The other way only the portal's own
 * packets pass, to a guest and port that asked.
 *
 * A guest keeps one stand-in address for all its connections, since the portal ties its form to the address. The TCP
 * checksum is adjusted, not made anew: one that was wrong stays wrong, and the receiver drops the packet.
 */
#include <string.h>

#include "rmc-nat.h"

static uint32_t get16(const uint8_t *p) { return (uint32_t)p[0] << 8 | p[1]; }
static uint32_t get32(const uint8_t *p) { return get16(p) << 16 | get16(p + 2); }
static void put16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { put16(p, v >> 16); put16(p + 2, v & 0xffff); }

static uint32_t header_sum(const uint8_t *ip)
{
    uint32_t s = 0;
    int i;

    for (i = 0; i < 20; i += 2)
        s += get16(ip + i);
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return s;
}

/* RFC 1624: the checksum at p after a 16-bit word it covers changed. */
static void adjust16(uint8_t *p, uint32_t was, uint32_t is)
{
    uint32_t s = (~get16(p) & 0xffff) + (~was & 0xffff) + is;

    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    put16(p, ~s & 0xffff);
}

static void adjust32(uint8_t *p, uint32_t was, uint32_t is)
{
    adjust16(p, was >> 16, is >> 16);
    adjust16(p, was & 0xffff, is & 0xffff);
}

/* The length of a plain IPv4 TCP packet within the len bytes at ip; 0 when it is anything else. */
static size_t tcp_packet(const uint8_t *ip, size_t len)
{
    size_t total, tcp;

    if (len < 40 || ip[0] != 0x45 || (total = get16(ip + 2)) < 40 || total > len || total > GN_PACKET_MAX)
        return 0;
    if ((get16(ip + 6) & 0xbfff) || ip[9] != 6 || header_sum(ip) != 0xffff)
        return 0;
    tcp = (size_t)(ip[32] >> 4) * 4;
    return tcp < 20 || tcp > total - 20 ? 0 : total;
}

/* Copies the packet with other addresses and ports. */
static void rewrite(uint8_t *out, const uint8_t *ip, size_t total, uint32_t src, uint32_t sport, uint32_t dst, uint32_t dport)
{
    uint8_t *tcp = out + 20;

    memcpy(tcp, ip + 20, total - 20);
    memset(out, 0, 20);
    out[0] = 0x45;
    put16(out + 2, (uint32_t)total);
    put16(out + 6, 0x4000);
    out[8] = 64;
    out[9] = 6;
    put32(out + 12, src);
    put32(out + 16, dst);
    put16(out + 10, ~header_sum(out) & 0xffff);
    adjust32(tcp + 16, get32(ip + 12), src);
    adjust32(tcp + 16, get32(ip + 16), dst);
    adjust16(tcp + 16, get16(ip + 20), sport);
    adjust16(tcp + 16, get16(ip + 22), dport);
    put16(tcp, sport);
    put16(tcp + 2, dport);
}

/* An address a single host can have, and not one of the portal's network. */
static int host_address(uint32_t a)
{
    return a >> 24 && a >> 24 != 127 && a < 0xe0000000u && (a & 0xffffff00u) != (GN_SERVER & 0xffffff00u);
}

static struct gn_guest *guest_of(struct gn_table *t, int64_t now_ms, const uint8_t mac[6], int add)
{
    struct gn_guest *place = NULL;
    int i;

    for (i = 0; i < GN_GUESTS; i++) {
        struct gn_guest *g = &t->guests[i];

        if (g->used && !memcmp(g->mac, mac, 6))
            return g;
        if (g->used && now_ms - g->at_ms < GN_IDLE_MS)
            continue;
        if (!place || (place->used && (!g->used || g->at_ms < place->at_ms)))
            place = g;
    }
    if (!add || !place)
        return NULL;
    memset(place, 0, sizeof(*place));
    memcpy(place->mac, mac, 6);
    place->used = 1;
    return place;
}

static struct gn_conn *conn_of(struct gn_guest *g, uint32_t port)
{
    int i;

    for (i = 0; i < GN_CONNS; i++)
        if (g->conns[i].guest && g->conns[i].port == port)
            return &g->conns[i];
    return NULL;
}

size_t gn_from_guest(struct gn_table *t, int64_t now_ms, const uint8_t *frame, size_t len, uint8_t out[GN_PACKET_MAX])
{
    const uint8_t *ip = frame + 14;
    uint32_t src, dst, port;
    struct gn_guest *g;
    struct gn_conn *c;
    size_t total;
    int first, i;

    if (len < 14 + 40 || get16(frame + 12) != GN_ETHERTYPE || ((frame[0] | frame[6]) & 1)
        || !(total = tcp_packet(ip, len - 14)))
        return 0;
    src = get32(ip + 12);
    dst = get32(ip + 16);
    port = get16(ip + 20);
    first = (ip[33] & 0x17) == 0x02;       /* SYN without FIN, RST or ACK */
    if (get16(ip + 22) != 80 || !port || !host_address(src) || !host_address(dst))
        return 0;

    g = guest_of(t, now_ms, frame + 6, first);
    if (!g)
        return 0;
    c = conn_of(g, port);
    if (!first && (!c || c->guest != src || c->asked != dst))
        return 0;
    if (!c)
        for (c = g->conns, i = 1; i < GN_CONNS && c->guest; i++)
            if (!g->conns[i].guest || g->conns[i].at_ms < c->at_ms)
                c = &g->conns[i];
    c->guest = src;
    c->asked = dst;
    c->port = (uint16_t)port;
    c->at_ms = g->at_ms = now_ms;
    memcpy(g->bssid, frame, 6);
    rewrite(out, ip, total, GN_FIRST + (uint32_t)(g - t->guests), port, GN_SERVER, GN_PORT);
    return total;
}

size_t gn_to_guest(struct gn_table *t, int64_t now_ms, const uint8_t *packet, size_t len, uint8_t out[GN_FRAME_MAX])
{
    size_t total = tcp_packet(packet, len);
    struct gn_guest *g;
    struct gn_conn *c;
    uint32_t place;

    if (!total || get32(packet + 12) != GN_SERVER || get16(packet + 20) != GN_PORT)
        return 0;
    place = get32(packet + 16) - GN_FIRST;
    if (place >= GN_GUESTS || !(g = &t->guests[place])->used || !(c = conn_of(g, get16(packet + 22))))
        return 0;
    c->at_ms = g->at_ms = now_ms;
    memcpy(out, g->mac, 6);
    memcpy(out + 6, g->bssid, 6);
    put16(out + 12, 0x0800);
    rewrite(out + 14, packet, total, c->asked, 80, c->guest, c->port);
    return 14 + total;
}

const struct gn_guest *gn_by_address(const struct gn_table *t, uint32_t address)
{
    uint32_t place = address - GN_FIRST;

    return place < GN_GUESTS && t->guests[place].used ? &t->guests[place] : NULL;
}
