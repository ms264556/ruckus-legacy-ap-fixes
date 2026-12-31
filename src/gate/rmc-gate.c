/* SPDX-License-Identifier: MIT */
/*
 * rmc-gate - what an AP that routes for its Site needs besides rmc_gate_mod.c, on firmware without dnsmasq and iptables (ZoneDirector 9.12.3):
 *   addresses for the clients on br1 (DHCP),
 *   the AP's ARP frames to WLANs with client isolation, as rmc-arp-relay does,
 *   and the module's settings, taken from br0 again every 2 s.
 *
 * rmc-gate <address/prefix> <first> <last> <seconds> <DNS server,...> <lease file> <state file>
 * One of the DNS servers may be the AP itself: the module hands its questions on.
 */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef PROC
#define PROC "/proc/rmc_gate"
#define ROUTES "/proc/net/route"
#define RESOLV "/etc/resolv.conf"
#endif
#define LEASES 1024
#define HOLD   30                        /* s an offer is kept */
#define PROBE  350                       /* ms to wait for the owner of an address that this program does not know of */

struct gate { uint32_t wan, mask, gw, lan, lan_mask, dns[2]; };       /* struct gate_net of the module; all in host order */

static struct lease { uint32_t ip; long end; unsigned char mac[6]; char name[32]; } leases[LEASES];     /* ip 0: free */
static struct offer { struct lease *l; long at; unsigned char q[600]; size_t n; } offers[8];           /* waiting for PROBE */
static uint32_t lan, mask, first, last, secs, dns[2];
static int in = -1, out = -1, dhcp = -1, changed, lan_index;
static const char *lease_file, *state_file;

static long now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000L + t.tv_nsec / 1000000; }
static long now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec; }
static uint32_t get32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static void put32(unsigned char *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }

/* ---- ARP past the bridge ---- */

static void to_wlans(const unsigned char *f, size_t n)
{
    struct sockaddr_ll at = { .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ARP), .sll_halen = ETH_ALEN };
    struct dirent *e;
    DIR *d = opendir("/sys/class/net/br1/brif");

    if (!d) return;
    memcpy(at.sll_addr, f, ETH_ALEN);
    while ((e = readdir(d)))
        if (!strncmp(e->d_name, "wlan", 4) && (at.sll_ifindex = if_nametoindex(e->d_name)))
            sendto(out, f, n, MSG_DONTWAIT, (struct sockaddr *)&at, sizeof at);
    closedir(d);
}

/* Asks who has ip; an answer to it takes the address out of what is offered. */
static void probe(uint32_t ip)
{
    unsigned char f[60] = { 255, 255, 255, 255, 255, 255 };
    struct ifreq r = { 0 };

    strcpy(r.ifr_name, "br1");
    if (ioctl(dhcp, SIOCGIFHWADDR, &r)) return;
    memcpy(f + 6, r.ifr_hwaddr.sa_data, 6);
    memcpy(f + 12, "\x08\x06\0\1\x08\0\6\4\0\1", 10);
    memcpy(f + 22, f + 6, 6);
    put32(f + 28, lan);
    put32(f + 38, ip);
    to_wlans(f, sizeof f);
}

/* ---- leases ---- */

static struct lease *by_mac(const unsigned char *mac)
{
    for (struct lease *l = leases; l < leases + LEASES; l++) if (l->ip && !memcmp(l->mac, mac, 6)) return l;
    return 0;
}

static struct lease *by_ip(uint32_t ip)
{
    for (struct lease *l = leases; l < leases + LEASES; l++) if (l->ip == ip) return l;
    return 0;
}

static int in_pool(uint32_t ip) { return ip >= first && ip <= last && ip != lan; }

/* The address for mac: its own, the one it wants, or a free one, by a number made of the MAC so that it gets the same one after a restart. fresh: nobody was seen on it. */
static struct lease *lease_for(const unsigned char *mac, uint32_t want, int *fresh)
{
    struct lease *l = by_mac(mac), *o;
    uint32_t h = 2166136261u, size = last - first + 1, i, ip = 0;

    *fresh = 0;
    if (l && in_pool(l->ip)) return l;
    for (i = 0; i < 6; i++) h = (h ^ mac[i]) * 16777619u;
    for (i = 0; i <= size && i < 4096; i++) {
        uint32_t t = i ? first + (h + i - 1) % size : want;
        if (!in_pool(t)) continue;
        o = by_ip(t);
        if (!o) { ip = t; break; }
        if (o->end < now()) { ip = t; o->ip = 0; break; }
    }
    if (!ip) return 0;
    if (!l) l = by_ip(0);
    if (!l) {                            /* the table is full: the one that ended first */
        for (l = o = leases; o < leases + LEASES; o++) if (o->end < l->end) l = o;
        if (l->end >= now()) return 0;
    }
    memset(l, 0, sizeof *l);
    l->ip = ip;
    memcpy(l->mac, mac, 6);
    l->end = now() + HOLD;
    *fresh = 1;
    return l;
}

/* The file is dnsmasq's, which the controller reads, with the wall clock. */
static void save(void)
{
    char tmp[128];
    long off = (long)time(0) - now();
    FILE *f;

    snprintf(tmp, sizeof tmp, "%s.new", lease_file);
    if (!(f = fopen(tmp, "w"))) return;
    for (struct lease *l = leases; l < leases + LEASES; l++)
        if (l->ip && l->end > now() + HOLD && memcmp(l->mac, "\0\0\0\0\0", 6))
            fprintf(f, "%ld %02x:%02x:%02x:%02x:%02x:%02x %u.%u.%u.%u %s *\n", l->end + off, l->mac[0], l->mac[1], l->mac[2], l->mac[3], l->mac[4], l->mac[5],
                    l->ip >> 24, l->ip >> 16 & 255, l->ip >> 8 & 255, l->ip & 255, *l->name ? l->name : "*");
    if (!fclose(f)) rename(tmp, lease_file);
    changed = 0;
}

static void load(void)
{
    long off = (long)time(0) - now(), end;
    unsigned m[6], a[4];
    char line[256], name[32];
    struct lease *l = leases;
    FILE *f = fopen(lease_file, "r");

    if (!f) return;
    while (l < leases + LEASES && fgets(line, sizeof line, f))
        if (sscanf(line, "%ld %x:%x:%x:%x:%x:%x %u.%u.%u.%u %31s", &end, m, m + 1, m + 2, m + 3, m + 4, m + 5, a, a + 1, a + 2, a + 3, name) == 12) {
            l->ip = a[0] << 24 | a[1] << 16 | a[2] << 8 | a[3];
            if (!in_pool(l->ip) || by_ip(l->ip) != l) { l->ip = 0; continue; }
            for (int i = 0; i < 6; i++) l->mac[i] = m[i];
            l->end = end - off;
            if (l->end > now() + (long)secs) l->end = now() + (long)secs;     /* the clock was set meanwhile */
            if (strcmp(name, "*")) strcpy(l->name, name);
            l++;
        }
    fclose(f);
}

/* ---- DHCP ---- */

enum { DISCOVER = 1, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE, INFORM };

static const unsigned char *option(const unsigned char *q, size_t n, int code, size_t *len)
{
    for (size_t i = 240; i < n && q[i] != 255; ) {
        if (!q[i]) { i++; continue; }
        if (i + 1 >= n || i + 2 + q[i + 1] > n) return 0;
        if (q[i] == code) { *len = q[i + 1]; return q + i + 2; }
        i += 2 + q[i + 1];
    }
    return 0;
}

static uint32_t option_ip(const unsigned char *q, size_t n, int code)
{
    size_t len;
    const unsigned char *o = option(q, n, code, &len);
    return o && len == 4 ? get32(o) : 0;
}

static unsigned char *add(unsigned char *p, int code, uint32_t v) { *p++ = code; *p++ = 4; put32(p, v); return p + 4; }

static void answer(const unsigned char *q, int type, uint32_t ip)
{
    unsigned char r[548] = { 2, 1, 6 }, *p = r + 240;
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(68), .sin_addr.s_addr = INADDR_BROADCAST };

    memcpy(r + 4, q + 4, 4);
    memcpy(r + 10, q + 10, 2);
    if (type != NAK) memcpy(r + 12, q + 12, 4);
    put32(r + 16, ip);
    memcpy(r + 28, q + 28, 16);
    memcpy(r + 236, "\x63\x82\x53\x63", 4);
    *p++ = 53; *p++ = 1; *p++ = type;
    p = add(p, 54, lan);
    if (type != NAK) {
        if (ip) { p = add(p, 51, secs); p = add(p, 58, secs / 2); p = add(p, 59, secs - secs / 8); }
        p = add(p, 1, mask);
        p = add(p, 28, lan | ~mask);
        p = add(p, 3, lan);
        *p++ = 6; *p++ = dns[1] ? 8 : 4;
        put32(p, dns[0]); p += 4;
        if (dns[1]) { put32(p, dns[1]); p += 4; }
        /* A client that has an address is told there. */
        if (get32(q + 12) && !(q[10] & 0x80)) to.sin_addr.s_addr = htonl(get32(q + 12));
    }
    *p++ = 255;
    sendto(dhcp, r, p - r < 300 ? 300 : (size_t)(p - r), MSG_DONTWAIT, (struct sockaddr *)&to, sizeof to);
}

static void take_name(struct lease *l, const unsigned char *q, size_t n)
{
    size_t len = 0, i, k = 0;
    const unsigned char *o = option(q, n, 12, &len);

    if (!o) return;
    for (i = 0; i < len && k < sizeof l->name - 1; i++)
        if ((o[i] | 32u) - 'a' < 26u || o[i] - (unsigned)'0' < 10u || o[i] == '-' || o[i] == '.' || o[i] == '_') l->name[k++] = o[i];
    l->name[k] = 0;
}

static void handle(const unsigned char *q, size_t n)
{
    size_t len = 0;
    const unsigned char *t, *mac = q + 28;
    uint32_t want, server, has;
    struct lease *l;
    int fresh;

    if (n < 241 || q[0] != 1 || q[1] != 1 || q[2] != 6 || memcmp(q + 236, "\x63\x82\x53\x63", 4) || get32(q + 24) || (mac[0] & 1)) return;
    t = option(q, n, 53, &len);
    if (!t || len != 1) return;
    want = option_ip(q, n, 50);
    server = option_ip(q, n, 54);
    has = get32(q + 12);
    switch (*t) {
    case DISCOVER:
        if (!(l = lease_for(mac, want, &fresh))) return;
        if (fresh) {
            for (struct offer *o = offers; o < offers + 8; o++)
                if (!o->l && n <= sizeof o->q) {
                    o->l = l; o->at = now_ms() + PROBE; memcpy(o->q, q, n); o->n = n;
                    probe(l->ip);
                    return;
                }
        }
        for (struct offer *o = offers; o < offers + 8; o++) if (o->l == l) return;      /* asked again meanwhile */
        answer(q, OFFER, l->ip);
        return;
    case REQUEST:
        if (server && server != lan) {   /* another server's */
            if ((l = by_mac(mac)) && l->end <= now() + HOLD) l->ip = 0;
            return;
        }
        if (!want) want = has;
        l = by_mac(mac);
        /* After a restart of the AP the clients go on with what they have, if nobody else does. */
        if (!l && !server && in_pool(want) && !by_ip(want)) l = lease_for(mac, want, &fresh);
        if (!l || l->ip != want || !in_pool(want)) { answer(q, NAK, 0); return; }
        l->end = now() + (long)secs;
        take_name(l, q, n);
        answer(q, ACK, l->ip);
        changed = 1;
        return;
    case DECLINE:
        /* Somebody has it: nobody gets it for a while. */
        if ((l = by_mac(mac)) && l->ip == want) { memset(l->mac, 0, 6); l->end = now() + 600; }
        return;
    case RELEASE:
        if ((l = by_mac(mac)) && l->ip == has) { l->ip = 0; changed = 1; }
        return;
    case INFORM:
        if (has) answer(q, ACK, 0);
        return;
    }
}

/* ---- the module's settings ---- */

static uint32_t address(int fd, int what)
{
    struct ifreq r = { 0 };
    strcpy(r.ifr_name, "br0");
    return ioctl(fd, what, &r) ? 0 : ntohl(((struct sockaddr_in *)&r.ifr_addr)->sin_addr.s_addr);
}

static void look(void)
{
    static struct gate told;
    static int first_time = 1;
    static const char *said;
    struct gate g = { .lan = lan, .lan_mask = mask };
    const char *state = "failed";
    char line[256], name[32];
    unsigned dst, gw, flags, a, b, c, d;
    int n = 0, f, up = 0;
    FILE *r;

    g.wan = address(dhcp, SIOCGIFADDR);
    g.mask = address(dhcp, SIOCGIFNETMASK);
    if (g.wan >> 16 == 0xa9fe) g.wan = 0;
    if (g.wan && (r = fopen(ROUTES, "r"))) {
        while (fgets(line, sizeof line, r))
            if (sscanf(line, "%31s %x %x %x", name, &dst, &gw, &flags) == 4 && !strcmp(name, "br0") && !dst && (flags & 3) == 3) { g.gw = ntohl(gw); break; }
        fclose(r);
    }
    if (g.wan && (r = fopen(RESOLV, "r"))) {
        while (n < 2 && fgets(line, sizeof line, r))
            if (sscanf(line, "nameserver %u.%u.%u.%u", &a, &b, &c, &d) == 4 && a < 224 && a != 127 && a) g.dns[n++] = a << 24 | b << 16 | c << 8 | d;
        fclose(r);
    }
    if (g.wan && !((g.wan ^ lan) & (mask & g.mask))) { g.wan = 0; state = "overlap"; }
    if (!g.wan) g.gw = g.dns[0] = g.dns[1] = 0;
    if (first_time || memcmp(&g, &told, sizeof g)) {
        if ((f = open(PROC, O_WRONLY)) >= 0) {
            if (write(f, &g, sizeof g) == sizeof g) { told = g; first_time = 0; }
            close(f);
        }
    }
    /* Read each time: a module that was loaded anew has no settings, and the reading keeps the gateway's MAC known. */
    if ((f = open(PROC, O_RDONLY)) >= 0) {
        n = read(f, line, sizeof line - 1);
        up = n > 6;
        if (up && g.wan && memcmp(line, "routes", 6)) first_time = 1;
        close(f);
    }
    /* Without an address on br0 yet it is up as well: the LAN stays a LAN. */
    if (up && strcmp(state, "overlap")) state = "up";
    if (state != said && (r = fopen(state_file, "w"))) {
        fprintf(r, "%s\n", state);
        if (!fclose(r)) said = state;
    }
}

static int number(const char *s, uint32_t *to)
{
    struct in_addr a;
    if (!inet_aton(s, &a)) return 0;
    *to = ntohl(a.s_addr);
    return 1;
}

int main(int argc, char **argv)
{
    /* What the AP sends itself, and answers to it; both ARP. */
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_ARP, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 128),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    struct sock_fprog prog = { sizeof code / sizeof *code, code };
    struct sockaddr_ll at = { .sll_family = AF_PACKET }, from;
    struct sockaddr_in me = { .sin_family = AF_INET, .sin_port = htons(67) };
    unsigned char f[1600];
    char *s;
    int one = 1, bits;
    long next = 0;

    if (argc != 8 || !(s = strchr(argv[1], '/')) || (bits = atoi(s + 1)) < 8 || bits > 30 || (*s = 0, !number(argv[1], &lan)) || !number(argv[2], &first)
        || !number(argv[3], &last) || first > last || (secs = strtoul(argv[4], 0, 10)) < 120) {
        fprintf(stderr, "usage: rmc-gate <address/prefix> <first> <last> <seconds> <DNS server,...> <lease file> <state file>\n");
        return 2;
    }
    mask = 0xffffffffu << (32 - bits);
    s = strtok(argv[5], ",");
    if (!s || !number(s, &dns[0]) || ((s = strtok(0, ",")) && !number(s, &dns[1]))) { fprintf(stderr, "rmc-gate: %s\n", argv[5]); return 2; }
    lease_file = argv[6];
    state_file = argv[7];
    load();

    dhcp = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (dhcp < 0 || setsockopt(dhcp, SOL_SOCKET, SO_BINDTODEVICE, "br1", 4) || setsockopt(dhcp, SOL_SOCKET, SO_BROADCAST, &one, sizeof one)
        || setsockopt(dhcp, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) || bind(dhcp, (struct sockaddr *)&me, sizeof me)) { perror("rmc-gate: port 67"); return 1; }
    in = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
    out = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
    lan_index = at.sll_ifindex = if_nametoindex("br1");
    at.sll_protocol = htons(ETH_P_ALL);
    if (in < 0 || out < 0 || !lan_index || setsockopt(in, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof prog) || bind(in, (struct sockaddr *)&at, sizeof at)) { perror("rmc-gate: br1"); return 1; }

    for (;;) {
        struct pollfd p[2] = { { .fd = dhcp, .events = POLLIN }, { .fd = in, .events = POLLIN } };
        long t = now_ms(), wait;
        ssize_t n;

        if (t >= next) { look(); if (changed) save(); next = t + 2000; }
        wait = next - t;
        for (struct offer *o = offers; o < offers + 8; o++) {
            if (!o->l) continue;
            if (o->at <= t) {
                struct lease *l = o->l;
                int gone = !l->ip || memcmp(l->mac, o->q + 28, 6);       /* taken meanwhile */
                o->l = 0;
                if (gone) handle(o->q, o->n); else answer(o->q, OFFER, l->ip);
                wait = 0;
            } else if (o->at - t < wait) wait = o->at - t;
        }
        if (poll(p, 2, wait) < 0 && errno != EINTR) return 1;
        if (p[0].revents) {
            n = recv(dhcp, f, sizeof f, MSG_DONTWAIT);
            if (n > 0) handle(f, n);
        }
        if (p[1].revents) {
            socklen_t l = sizeof from;
            n = recvfrom(in, f, 128, MSG_DONTWAIT, (struct sockaddr *)&from, &l);
            if (n < 0 && errno != EAGAIN && errno != EINTR) sleep(1);    /* the bridge went down: said once */
            if (n < 42) continue;
            if (from.sll_pkttype == PACKET_OUTGOING) to_wlans(f, n);
            else for (struct offer *o = offers; o < offers + 8; o++)
                if (o->l && get32(f + 28) == o->l->ip && memcmp(f + 22, o->q + 28, 6)) {  /* somebody else has it */
                    memset(o->l->mac, 0, 6);
                    o->l->end = now() + 600;
                    o->at = 0;
                }
        }
    }
}
