// SPDX-License-Identifier: MIT
/*
 * rmc-dpi - the traffic engine for APs without one (docs/dpi.md): blocks sites by category, reports usage by application
 * and puts calls and games first. The kernel module rmc_dpi.ko hands it the frames that carry a name and counts bytes; the
 * categories come from rmc-urlfilter, asked over its socket as the firmwares' own engine does.
 *
 * Usage: rmc-dpi [-f] [-v] -c <config> [-s <socket of rmc-urlfilter>] [-r <report file>] [-x <program>] [-i <seconds>] [-k <file>]
 *   -c  the policies of avpd's web_filter_config.txt ("[policy]" blocks, ZdUrlPolicy.File in the controller), then a line for
 *       each network: "<bssid> <policy id, 0 for none> [count] [prio|prio-video]", and
 *       "guard <bssid>" for each whose clients may not act as a router or DHCP server. Read again on SIGHUP.
 *   -r  the usage report, written every -i seconds (300) in the form statd uploads (ApStatsDecoder.DecodeAvcReport)
 *   -x  run with the report's path once it is written; removes the file
 *   -k  keep the last list in the flash and its description in this file (rmc-keep.h), for when rmc-urlfilter does not run or has no list
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "rmc-dpi.h"
#include "rmc-keep.h"
#include "rmc-names.h"

#define MAX_POLICIES 16
#define MAX_NETS     32
#define MAX_CATS     16
#define MAX_DOMAINS  8
#define HOST_MAX     256
#define SITE_MAX     40
#define SERVERS      2048         /* addresses with a name */
#define USES         768          /* clients times applications in one report */
#define ASK_WAIT_MS  120          /* rmc-urlfilter answers within 80 */
#define HELLOS       16           /* ClientHellos of more than one segment */
#define HELLO_MAX    3072
#define EARLY_S      120          /* a full report goes out before its time, but not oftener than this */
#define FILTER_FILE  "/tmp/rmc-content-filter/filter.bin"
#define RADIUS_FLASH "/writable/rmc-radiusd/flash.conf"
#define TOS_VOICE    0xc0         /* what the other firmwares' engine marks calls and games with */
#define TOS_VIDEO    0xa0

struct policy { char id[40]; int ncats, ndomains; unsigned cats[MAX_CATS]; char domains[MAX_DOMAINS][64]; };
struct net { unsigned char bssid[6]; char policy[40]; unsigned flags; unsigned char call_tos; };
struct wlan { unsigned char bssid[6]; const struct net *net; char ssid[33]; };

/* What a client calls an address: its application, or the site. */
struct server { unsigned char mac[6], ip[16]; const struct app *app; char site[SITE_MAX]; uint32_t used; };
struct use { unsigned char mac[6]; int wlan, port; char app[SITE_MAX + 8]; const char *category; uint64_t up, down; };

static struct policy policies[MAX_POLICIES];
static struct net nets[MAX_NETS];
static struct wlan wlans[DPI_WLANS];
static int npolicies, nnets, nuses, verbose, proc_fd = -1, raw_fd = -1, ask_fd = -1;
static struct server servers[SERVERS];
static struct use uses[USES];
static const char *conf_path, *report_path, *upload, *filter_sock = "/tmp/urlfilter_evt.sock", *filter_file = FILTER_FILE, *kept_path;
static unsigned char ap_mac[6];
static volatile sig_atomic_t reload, stop;

static uint32_t now_s(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint32_t)t.tv_sec;
}

static uint32_t now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint32_t)t.tv_sec * 1000u + (uint32_t)(t.tv_nsec / 1000000);
}

/* ---- configuration ------------------------------------------------------------------------------------------------ */

static int parse_mac(const char *s, unsigned char *mac)
{
    unsigned v[6];
    if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) return -1;
    for (int i = 0; i < 6; i++) mac[i] = (unsigned char)v[i];
    return 0;
}

/* The n-th field of a line of fields ended by ';', copied to out. */
static void field(const char *line, int n, char *out, size_t size)
{
    while (n-- > 0) {
        line = strchr(line, ';');
        if (!line) { *out = 0; return; }
        line++;
    }
    size_t len = strcspn(line, ";\r\n");
    if (len >= size) len = size - 1;
    memcpy(out, line, len);
    out[len] = 0;
}

/* name;id;4;<n>;<categories>,;<n>;<allowed>;<n>;<blocked domains>,;... */
static void parse_policy(const char *line)
{
    if (npolicies == MAX_POLICIES) return;
    struct policy *p = &policies[npolicies++];
    char text[600];
    memset(p, 0, sizeof *p);
    field(line, 1, p->id, sizeof p->id);
    field(line, 4, text, sizeof text);
    for (char *t = strtok(text, ","); t && p->ncats < MAX_CATS; t = strtok(NULL, ",")) p->cats[p->ncats++] = (unsigned)atoi(t);
    field(line, 8, text, sizeof text);
    for (char *t = strtok(text, ","); t && p->ndomains < MAX_DOMAINS; t = strtok(NULL, ","))
        if (strcmp(t, "-")) snprintf(p->domains[p->ndomains++], sizeof p->domains[0], "%s", t);
}

static int load_config(void)
{
    FILE *f = fopen(conf_path, "r");
    char line[2048];
    int in_policy = 0;
    if (!f) { syslog(LOG_ERR, "%s: %s", conf_path, strerror(errno)); return -1; }
    npolicies = nnets = 0;
    while (fgets(line, sizeof line, f)) {
        if (!strncmp(line, "[policy]", 8)) { in_policy = 1; continue; }
        if (line[0] == '[') { in_policy = 0; continue; }
        if (in_policy) { parse_policy(line); continue; }
        struct net n = { .call_tos = TOS_VOICE };
        if (!strncmp(line, "guard ", 6)) {                            /* a line of its own: earlier versions pass over it */
            int at = 0;
            if (parse_mac(line + 6, n.bssid)) continue;
            while (at < nnets && memcmp(nets[at].bssid, n.bssid, 6)) at++;
            if (at == MAX_NETS) continue;
            if (at == nnets) nets[nnets++] = n;
            nets[at].flags |= DPI_GUARD;
            continue;
        }
        if (parse_mac(line, n.bssid) || nnets == MAX_NETS) continue;
        strtok(line, " \r\n");
        for (char *t = strtok(NULL, " \r\n"); t; t = strtok(NULL, " \r\n")) {
            if (!strcmp(t, "count")) n.flags |= DPI_COUNT;
            else if (!strcmp(t, "prio")) n.flags |= DPI_PRIO;
            else if (!strcmp(t, "prio-video")) { n.flags |= DPI_PRIO; n.call_tos = TOS_VIDEO; }
            else if (strcmp(t, "0")) { snprintf(n.policy, sizeof n.policy, "%s", t); n.flags |= DPI_BLOCK; }
        }
        nets[nnets++] = n;
    }
    fclose(f);
    for (int i = 0; i < DPI_WLANS; i++) wlans[i].net = NULL;      /* pointed into the old ones */
    return 0;
}

/* ---- the module --------------------------------------------------------------------------------------------------- */

static void command(uint32_t op, uint32_t id, uint32_t arg, const struct dpi_key *key)
{
    struct dpi_cmd c = { .op = op, .id = id, .arg = arg };
    if (key) c.key = *key;
    if (write(proc_fd, &c, sizeof c) != sizeof c) syslog(LOG_WARNING, "/proc/" DPI_PROC ": %s", strerror(errno));
}

/* The interface of a BSS is another one each time the AP makes it, so they are looked at again and again. */
static void find_networks(int again)
{
    char path[40];
    struct { char name[IFNAMSIZ]; union { struct sockaddr mac; struct { void *p; uint16_t len, flags; } text; char room[16]; } u; } w;
    for (int i = 0; i < DPI_WLANS; i++) {
        const struct net *net = NULL;
        memset(&w, 0, sizeof w);
        snprintf(w.name, sizeof w.name, "wlan%d", i);
        /* An ioctl for a name that is not there has the kernel start modprobe. */
        snprintf(path, sizeof path, "/sys/class/net/%s", w.name);
        if (!access(path, F_OK) && !ioctl(raw_fd, 0x8B15 /* SIOCGIWAP */, &w)) {
            for (int n = 0; n < nnets && !net; n++)
                if (!memcmp(nets[n].bssid, w.u.mac.sa_data, 6)) net = &nets[n];
            if (net) {
                char ssid[34] = "";
                memset(&w.u, 0, sizeof w.u);
                w.u.text.p = ssid;
                w.u.text.len = 33;
                if (!ioctl(raw_fd, 0x8B1B /* SIOCGIWESSID */, &w)) { ssid[w.u.text.len < 33 ? w.u.text.len : 32] = 0; memcpy(wlans[i].ssid, ssid, 33); }
            }
        }
        if (net != wlans[i].net || again) {                               /* again: a network that is gone from the configuration too */
            wlans[i].net = net;
            command(DPI_NET, (uint32_t)i, net ? net->flags : 0, NULL);
            if (verbose) syslog(LOG_INFO, "wlan%d: flags %u, policy %s", i, net ? net->flags : 0, net ? net->policy : "");
        }
    }
}

/* ---- names in packets --------------------------------------------------------------------------------------------- */

struct view {
    const unsigned char *l2, *ip, *l4, *payload, *end;
    int l2len, v6, proto;
};

static int look(const unsigned char *frame, size_t n, int l2len, struct view *v)
{
    if (n < (size_t)l2len + 28) return -1;
    v->l2 = frame;
    v->l2len = l2len;
    v->ip = frame + l2len;
    v->end = frame + n;
    v->v6 = v->ip[0] >> 4 == 6;
    size_t head = v->v6 ? 40 : (size_t)(v->ip[0] & 15) * 4, size;
    v->proto = v->v6 ? v->ip[6] : v->ip[9];
    size = v->v6 ? 40u + (v->ip[4] << 8 | v->ip[5]) : (size_t)(v->ip[2] << 8 | v->ip[3]);
    if (v->ip + size < v->end) v->end = v->ip + size;             /* padding */
    v->l4 = v->ip + head;
    if (v->end < v->l4 + (v->proto == 6 ? 20 : 8)) return -1;
    v->payload = v->l4 + (v->proto == 6 ? (v->l4[12] >> 4) * 4 : 8);
    return v->payload <= v->end ? 0 : -1;
}

/* A name of a DNS message from *at on, in lower case. Returns 0, with *at behind it. */
static int dns_name(const unsigned char *m, size_t n, size_t *at, char *out)
{
    size_t p = *at, len = 0;
    int jumps = 0;
    for (;;) {
        if (p >= n) return -1;
        unsigned c = m[p];
        if (c >= 0xc0) {
            if (p + 1 >= n || ++jumps > 8) return -1;
            if (jumps == 1) *at = p + 2;
            p = (c & 0x3f) << 8 | m[p + 1];
            continue;
        }
        if (c > 63) return -1;
        if (!c) break;
        if (p + 1 + c > n || len + c + 2 > HOST_MAX) return -1;
        if (len) out[len++] = '.';
        for (unsigned i = 0; i < c; i++) {
            char b = (char)m[p + 1 + i];
            /* What is no host name may be a zero or a dot: such a name matches nothing. */
            out[len++] = b >= 'A' && b <= 'Z' ? (char)(b + 32) : b > ' ' && b < 127 && b != '.' ? b : '?';
        }
        p += 1 + c;
    }
    out[len] = 0;
    if (!jumps) *at = p + 1;
    return 0;
}

/* The server name of a TLS ClientHello, -1 also when it is in what is still to come (more_of_hello). */
static int tls_name(const unsigned char *p, const unsigned char *end, char *out)
{
    size_t n = (size_t)(end - p), at = 5 + 4 + 2 + 32;
    if (n < at + 1 || p[0] != 0x16 || p[5] != 1) return -1;
    at += 1u + p[at];                                              /* session */
    if (at + 2 > n) return -1;
    at += 2u + (p[at] << 8 | p[at + 1]);                           /* ciphers */
    if (at + 1 > n) return -1;
    at += 1u + p[at] + 2;                                          /* compression, length of the extensions */
    while (at + 4 <= n) {
        size_t type = p[at] << 8 | p[at + 1], len = p[at + 2] << 8 | p[at + 3];
        at += 4;
        if (type == 0) {
            if (at + 5 > n || p[at + 2] != 0) return -1;
            len = p[at + 3] << 8 | p[at + 4];
            if (!len || len >= HOST_MAX || at + 5 + len > n) return -1;
            for (size_t i = 0; i < len; i++) { char c = (char)p[at + 5 + i]; if (c <= ' ' || c >= 127) return -1; out[i] = c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }
            out[len] = 0;
            return 0;
        }
        at += len;
    }
    return -1;
}

static int http_name(const unsigned char *p, const unsigned char *end, char *out)
{
    for (; end - p > 7; p++) {
        if (p[0] != '\n' || strncasecmp((const char *)p + 1, "host:", 5)) continue;
        size_t n = 0;
        for (p += 6; p < end && *p == ' '; p++) ;
        for (; p < end && *p > ' ' && *p != ':' && *p < 127 && n < HOST_MAX - 1; p++) out[n++] = *p >= 'A' && *p <= 'Z' ? (char)(*p + 32) : (char)*p;
        out[n] = 0;
        return n ? 0 : -1;
    }
    return -1;
}

static int question(const struct view *v, char *host, size_t *behind)
{
    const unsigned char *m = v->payload;
    size_t n = (size_t)(v->end - m), at = 12;
    if (n < 17 || (m[2] & 0x78) || m[4] || m[5] != 1 || dns_name(m, n, &at, host) || at + 4 > n) return -1;
    *behind = at + 4;
    return 0;
}

static int name_in(const struct view *v, char *host)
{
    size_t behind;
    if (v->proto == 17) return question(v, host, &behind);
    return v->payload < v->end && v->payload[0] == 0x16 ? tls_name(v->payload, v->end, host) : http_name(v->payload, v->end, host);
}

/* ---- what is blocked ---------------------------------------------------------------------------------------------- */

/* Asks rmc-urlfilter, with the request and reply of 3.6 to 5.x (src/urlfilter/rmc-urlfilter.c). Returns the number of categories. */
static int categories(const char *host, uint32_t *cats)
{
    unsigned char req[0xb8] = { 0 }, reply[0x140];
    struct sockaddr_un to = { .sun_family = AF_UNIX };
    uint32_t type = 2;
    if (keep_loaded()) return keep_categories(host, cats);         /* it does not run, or has no list yet */
    if (strlen(host) >= 0x40) host += strlen(host) - 0x3f;         /* its end names the site */
    memcpy(req, &type, 4);
    memcpy(req + 0x78, host, strlen(host));
    snprintf(to.sun_path, sizeof to.sun_path, "%s", filter_sock);
    while (recv(ask_fd, reply, sizeof reply, MSG_DONTWAIT) > 0) ;  /* one that came too late */
    if (sendto(ask_fd, req, sizeof req, MSG_DONTWAIT, (struct sockaddr *)&to, sizeof to) < 0) return 0;
    uint32_t last, confidence, start = now_ms(), gone;
    struct pollfd p = { ask_fd, POLLIN, 0 };
    do {                                                           /* the reply names the host: one that came too late is another's */
        gone = now_ms() - start;
        if (gone >= ASK_WAIT_MS || poll(&p, 1, (int)(ASK_WAIT_MS - gone)) != 1) return 0;
    } while (recv(ask_fd, reply, sizeof reply, MSG_DONTWAIT) < 0x94 + 0x40 || memcmp(reply + 0x94, req + 0x78, 0x40));
    memcpy(&last, reply + 0x1c, 4);
    memcpy(&confidence, reply + 0x20, 4);
    if (!confidence || last > 4) return 0;
    memcpy(cats, reply + 8, 4 * (last + 1));
    return (int)last + 1;
}

static int is_blocked(const char *id, const char *host)
{
    const struct policy *p = NULL;
    uint32_t cats[5];
    size_t n = strlen(host);
    for (int i = 0; i < npolicies; i++) if (!strcmp(policies[i].id, id)) p = &policies[i];
    if (!p) return 0;
    for (int i = 0; i < p->ndomains; i++) {
        size_t m = strlen(p->domains[i]);
        if (n >= m && !strcmp(host + n - m, p->domains[i]) && (n == m || host[n - m - 1] == '.')) return 1;
    }
    int count = categories(host, cats);
    for (int i = 0; i < count; i++)
        for (int j = 0; j < p->ncats; j++)
            if (cats[i] == p->cats[j]) return 1;
    return 0;
}

/* ---- the answer to a blocked client ------------------------------------------------------------------------------- */

static uint32_t add16(const unsigned char *p, size_t n, uint32_t sum)
{
    for (; n > 1; p += 2, n -= 2) sum += (uint32_t)(p[0] << 8 | p[1]);
    if (n) sum += (uint32_t)p[0] << 8;
    return sum;
}
static void put16(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 8); p[1] = (unsigned char)v; }
static uint32_t fold(uint32_t s) { while (s >> 16) s = (s & 0xffff) + (s >> 16); return ~s & 0xffff; }

/* The reply's frame up to its TCP or UDP header, from the client's with both ends changed. Returns the length of the headers. */
static size_t turn_round(const struct view *v, unsigned char *out, size_t l4len)
{
    size_t head = v->v6 ? 40 : 20;
    unsigned char *ip = out + v->l2len;
    memcpy(out, v->l2 + 6, 6);
    memcpy(out + 6, v->l2, 6);
    memcpy(out + 12, v->l2 + 12, (size_t)v->l2len - 12);
    memset(ip, 0, head);
    if (v->v6) {
        ip[0] = 0x60;
        put16(ip + 4, (uint32_t)l4len);
        ip[6] = (unsigned char)v->proto;
        ip[7] = 64;
        memcpy(ip + 8, v->ip + 24, 16);
        memcpy(ip + 24, v->ip + 8, 16);
    } else {
        ip[0] = 0x45;
        put16(ip + 2, (uint32_t)(20 + l4len));
        ip[6] = 0x40;
        ip[8] = 64;
        ip[9] = (unsigned char)v->proto;
        memcpy(ip + 12, v->ip + 16, 4);
        memcpy(ip + 16, v->ip + 12, 4);
        put16(ip + 10, fold(add16(ip, 20, 0)));
    }
    memcpy(ip + head, v->l4 + 2, 2);
    memcpy(ip + head + 2, v->l4, 2);
    return (size_t)v->l2len + head;
}

static uint32_t l4_sum(const struct view *v, const unsigned char *ip, const unsigned char *l4, size_t n)
{
    uint32_t sum = add16(ip + (v->v6 ? 8 : 12), v->v6 ? 32 : 8, (uint32_t)v->proto + (uint32_t)n);
    return fold(add16(l4, n, sum));
}

/* "No such name" to a DNS question, a reset to a connection. Returns the frame's length, 0 for none. */
static size_t refusal(const struct view *v, unsigned char *out)
{
    size_t n, at;
    if (v->proto == 17) {
        char host[HOST_MAX];
        size_t q;
        if (question(v, host, &q)) return 0;
        n = 8 + q;
        at = turn_round(v, out, n);
        unsigned char *u = out + at, *m = u + 8;
        put16(u + 4, (uint32_t)n);
        put16(u + 6, 0);
        memcpy(m, v->payload, q);
        m[2] = 0x80 | (m[2] & 1);                                  /* an answer; recursion as asked for */
        m[3] = 0x83;                                               /* recursion available, no such name */
        memset(m + 6, 0, 6);
        uint32_t sum = l4_sum(v, out + v->l2len, u, n);
        put16(u + 6, sum ? sum : 0xffff);
        return at + n;
    }
    n = 20;
    at = turn_round(v, out, n);
    unsigned char *t = out + at;
    uint32_t seq;
    memset(t + 4, 0, 16);
    memcpy(t + 4, v->l4 + 8, 4);
    memcpy(&seq, v->l4 + 4, 4);
    seq = htonl(ntohl(seq) + (uint32_t)(v->end - v->payload));
    memcpy(t + 8, &seq, 4);
    t[12] = 0x50;
    t[13] = 0x14;                                                  /* RST, ACK */
    put16(t + 16, l4_sum(v, out + v->l2len, t, n));
    return at + n;
}

static void refuse(const struct view *v, int wlan)
{
    unsigned char out[1600];
    char name[IFNAMSIZ];
    size_t n = refusal(v, out);
    struct sockaddr_ll to = { .sll_family = AF_PACKET, .sll_halen = 6 };
    snprintf(name, sizeof name, "wlan%d", wlan);
    to.sll_ifindex = (int)if_nametoindex(name);
    if (n && to.sll_ifindex) sendto(raw_fd, out, n, 0, (struct sockaddr *)&to, sizeof to);
}

/* ---- whose traffic it is ------------------------------------------------------------------------------------------ */

static struct server *server_of(const unsigned char *mac, const unsigned char *ip, int make)
{
    uint32_t h = 0;
    struct server *old = NULL;
    for (int i = 3; i < 6; i++) h = h * 31 + mac[i];
    for (int i = 0; i < 16; i++) h = h * 31 + ip[i];
    h ^= h >> 11;
    for (int i = 0; i < 8; i++) {
        struct server *s = &servers[(h + (uint32_t)i) % SERVERS];
        if (s->used && !memcmp(s->ip, ip, 16) && !memcmp(s->mac, mac, 6)) return s;
        if (!old || s->used < old->used) old = s;
    }
    if (!make) return NULL;
    memset(old, 0, sizeof *old);
    memcpy(old->mac, mac, 6);
    memcpy(old->ip, ip, 16);
    return old;
}

static struct server *learn(const unsigned char *mac, const unsigned char *ip, const char *host)
{
    struct server *s = server_of(mac, ip, 1);
    s->app = app_of_host(host);
    snprintf(s->site, sizeof s->site, "%s", site_of_host(host));
    s->used = now_s() + 1;
    return s;
}

static const struct app *app_of_flow(const struct dpi_key *k, struct server **s)
{
    int port = k->port[0] << 8 | k->port[1];
    const struct app *a;
    *s = server_of(k->mac, k->ip, 0);
    if (*s) (*s)->used = now_s() + 1;
    if (*s && (*s)->app) return (*s)->app;
    a = app_of_server(k->ip, k->proto == 17, port);
    return a;
}

/* Calls all, of a game only what is UDP: its downloads are not in a hurry. */
static int tos_of(const struct app *a, const struct dpi_key *k, const struct net *net)
{
    if (!a || !net || !(net->flags & DPI_PRIO)) return 0;
    return a->class == CALL ? net->call_tos : a->class == GAME && k->proto == 17 ? TOS_VIDEO : 0;
}

static void classify(const struct dpi_key *key, const struct app *a, int wlan)
{
    struct dpi_key k = *key;
    int tos = tos_of(a, key, wlan >= 0 && wlan < DPI_WLANS ? wlans[wlan].net : NULL);
    if (tos == k.tos) return;
    k.tos = (unsigned char)tos;
    command(DPI_CLASS, 0, 0, &k);
}

static void to_ip16(const struct view *v, int dst, unsigned char *ip)
{
    static const unsigned char mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (v->v6) { memcpy(ip, v->ip + (dst ? 24 : 8), 16); return; }
    memcpy(ip, mapped, 12);
    memcpy(ip + 12, v->ip + (dst ? 16 : 12), 4);
}

/* The addresses of a DNS answer are named after the question, whatever aliases lead to them. */
static void learn_answer(const struct view *v)
{
    static const unsigned char mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    const unsigned char *m = v->payload;
    size_t n = (size_t)(v->end - m), at = 12;
    char host[HOST_MAX], alias[HOST_MAX];
    unsigned char ip[16];
    if (n < 17 || !(m[2] & 0x80) || m[5] != 1 || dns_name(m, n, &at, host)) return;
    at += 4;
    for (int left = m[6] << 8 | m[7]; left > 0; left--) {
        if (dns_name(m, n, &at, alias) || at + 10 > n) return;
        int type = m[at] << 8 | m[at + 1];
        size_t len = (size_t)(m[at + 8] << 8 | m[at + 9]);
        at += 10;
        if (at + len > n) return;
        if (type == 1 && len == 4) { memcpy(ip, mapped, 12); memcpy(ip + 12, m + at, 4); learn(v->l2, ip, host); }
        if (type == 28 && len == 16) learn(v->l2, m + at, host);
        at += len;
    }
}

/* ---- a ClientHello of more than one segment ----------------------------------------------------------------------- */

/* A post-quantum key fills most of a segment, and browsers put the name before or behind it by chance. The module sends the
 * segments that follow too; the first ones have gone on by then, and the server waits for the rest. */
static struct hello { unsigned char mac[6], ip[16], ports[4]; uint32_t seq, used; size_t have; int decided; unsigned char b[HELLO_MAX]; } hellos[HELLOS];
enum { UNDECIDED, PASSED, BLOCKED };

/* The unfinished ClientHello that this segment starts or goes on with, or NULL. */
static struct hello *more_of_hello(const struct view *v)
{
    static uint32_t turn;
    struct hello *h = NULL, *old = &hellos[0];
    unsigned char ip[16];
    uint32_t seq;
    size_t n = (size_t)(v->end - v->payload);
    if (v->proto != 6 || !n) return NULL;
    to_ip16(v, 1, ip);
    memcpy(&seq, v->l4 + 4, 4);
    seq = ntohl(seq);
    for (int i = 0; i < HELLOS; i++) {
        if (hellos[i].have && !memcmp(hellos[i].ports, v->l4, 4) && !memcmp(hellos[i].ip, ip, 16) && !memcmp(hellos[i].mac, v->l2 + 6, 6)) h = &hellos[i];
        if (hellos[i].used < old->used) old = &hellos[i];
    }
    if (h && seq != h->seq && seq - h->seq <= h->have) {
        if (seq - h->seq == h->have && n <= HELLO_MAX - h->have) { memcpy(h->b + h->have, v->payload, n); h->have += n; }
        return h;
    }
    if (n < 6 || n > HELLO_MAX || v->payload[0] != 0x16 || v->payload[5] != 1 || n >= 5u + (size_t)(v->payload[3] << 8 | v->payload[4])) return NULL;
    if (!h) h = old;
    memcpy(h->mac, v->l2 + 6, 6);
    memcpy(h->ip, ip, 16);
    memcpy(h->ports, v->l4, 4);
    h->seq = seq;
    h->used = ++turn;
    h->have = n;
    h->decided = UNDECIDED;
    memcpy(h->b, v->payload, n);
    return h;
}

/* ---- frames from the module --------------------------------------------------------------------------------------- */

static void take_frame(const unsigned char *b, size_t n)
{
    struct dpi_msg h;
    struct view v;
    char host[HOST_MAX];
    if (n < 14 + sizeof h) return;
    memcpy(&h, b + 14, sizeof h);
    b += 14 + sizeof h;
    n -= 14 + sizeof h;
    const struct net *net = h.wlan < DPI_WLANS ? wlans[h.wlan].net : NULL;
    int good = !look(b, n, h.l2 == 18 ? 18 : 14, &v), named = 0, blocked = 0;
    if (good && h.dir == DPI_DOWN) { learn_answer(&v); return; }
    struct hello *more = good ? more_of_hello(&v) : NULL;
    if (more && more->decided) {                                   /* the name was in an earlier segment */
        if (h.kind == DPI_ASK) command(DPI_VERDICT, h.id, more->decided == PASSED, NULL);
        return;
    }
    if (good) named = more ? !tls_name(more->b, more->b + more->have, host) : !name_in(&v, host);
    if (h.kind == DPI_ASK) {
        blocked = named && net && (net->flags & DPI_BLOCK) && is_blocked(net->policy, host);
        command(DPI_VERDICT, h.id, !blocked, NULL);
        if (blocked) refuse(&v, h.wlan);
        if (verbose) syslog(LOG_INFO, "wlan%d %s: %s", h.wlan, named ? host : "(no name)", blocked ? "blocked" : "passed");
    }
    if (more && named) more->decided = blocked ? BLOCKED : PASSED;
    if (named && !blocked && v.proto == 6 && net && (net->flags & (DPI_COUNT | DPI_PRIO))) {
        struct dpi_key k = { .proto = 6 };
        memcpy(k.mac, v.l2 + 6, 6);
        to_ip16(&v, 1, k.ip);
        memcpy(k.port, v.l4 + 2, 2);
        classify(&k, learn(k.mac, k.ip, host)->app, h.wlan);
    }
}

static void write_report(void);

static void add_use(const struct dpi_flow *f)
{
    static uint32_t early;
    struct server *s;
    const struct app *a = app_of_flow(&f->key, &s);
    char text[INET6_ADDRSTRLEN];
    const char *name, *category = "Web";
    int wlan = f->key.wlan, i;
    classify(&f->key, a, wlan);
    if (wlan >= DPI_WLANS || !wlans[wlan].net || !(wlans[wlan].net->flags & DPI_COUNT)) return;
    if (a) { name = a->name; category = a->category; }
    else if (s) name = s->site;
    else {
        int v4 = f->key.ip[10] == 0xff && f->key.ip[11] == 0xff && !f->key.ip[0];
        name = inet_ntop(v4 ? AF_INET : AF_INET6, f->key.ip + (v4 ? 12 : 0), text, sizeof text);
        category = "Unknown";
    }
    for (i = 0; i < nuses; i++)
        if (!memcmp(uses[i].mac, f->key.mac, 6) && uses[i].wlan == wlan && !strcmp(uses[i].app, name)) break;
    if (i == USES) {                                               /* full: reported now, or left out rather than put to another */
        if (early && (int32_t)(now_s() - early) < EARLY_S) return;
        early = now_s() | 1;
        write_report();
        nuses = i = 0;
    }
    if (i == nuses) {
        nuses++;
        memset(&uses[i], 0, sizeof uses[i]);
        memcpy(uses[i].mac, f->key.mac, 6);
        uses[i].wlan = wlan;
        uses[i].port = f->key.port[0] << 8 | f->key.port[1];
        uses[i].category = category;
        snprintf(uses[i].app, sizeof uses[i].app, "%s", name);
    }
    uses[i].up += f->up;
    uses[i].down += f->down;
}

static void read_flows(void)
{
    static struct dpi_flow f[3072 / sizeof(struct dpi_flow)];
    ssize_t n;
    while ((n = read(proc_fd, f, sizeof f)) > 0)
        for (size_t i = 0; i < (size_t)n / sizeof *f; i++) add_use(&f[i]);
}

/* ---- the report --------------------------------------------------------------------------------------------------- */

static unsigned char *put_varint(unsigned char *p, uint64_t v) { for (; v > 127; v >>= 7) *p++ = (unsigned char)(v | 128); *p++ = (unsigned char)v; return p; }
static unsigned char *put_number(unsigned char *p, int f, uint64_t v) { return v ? put_varint(put_varint(p, (uint64_t)f << 3), v) : p; }
static unsigned char *put_text(unsigned char *p, int f, const char *s)
{
    size_t n = strlen(s);
    if (!n) return p;
    p = put_varint(put_varint(p, (uint64_t)f << 3 | 2), n);
    memcpy(p, s, n);
    return p + n;
}
static unsigned char *put_mac(unsigned char *p, int f, const unsigned char *m)
{
    char t[18];
    snprintf(t, sizeof t, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    return put_text(p, f, t);
}

static void write_report(void)
{
    char tmp[256];
    unsigned char b[400], head[16], *p;
    FILE *f;
    struct ifreq r = { .ifr_name = "br0" };
    if (!report_path || !nuses) return;
    if (!ioctl(raw_fd, SIOCGIFHWADDR, &r)) memcpy(ap_mac, r.ifr_hwaddr.sa_data, 6);
    snprintf(tmp, sizeof tmp, "%s.new", report_path);
    f = fopen(tmp, "wb");
    if (!f) { syslog(LOG_WARNING, "%s: %s", tmp, strerror(errno)); return; }
    p = put_text(b, 1, "rmc-dpi");
    p = put_number(p, 5, (uint64_t)time(NULL));
    fwrite(b, 1, (size_t)(p - b), f);
    for (int i = 0; i < nuses; i++) {
        const struct use *u = &uses[i];
        p = put_text(b, 1, u->app);
        p = put_number(p, 2, (uint64_t)u->port);
        p = put_mac(p, 3, u->mac);
        p = put_mac(p, 4, ap_mac);
        p = put_text(p, 5, wlans[u->wlan].ssid);
        p = put_number(p, 6, u->up);
        p = put_number(p, 7, u->down);
        p = put_number(p, 8, u->up + u->down);
        p = put_text(p, 9, u->category);
        unsigned char *q = put_varint(put_varint(head, 4 << 3 | 2), (uint64_t)(p - b));
        fwrite(head, 1, (size_t)(q - head), f);
        fwrite(b, 1, (size_t)(p - b), f);
    }
    nuses = 0;
    if (fclose(f) || rename(tmp, report_path)) { syslog(LOG_WARNING, "%s: %s", report_path, strerror(errno)); unlink(tmp); return; }
    if (!upload) return;
    pid_t pid = fork();
    if (pid) return;
    execl(upload, upload, report_path, (char *)NULL);
    _exit(127);
}

/* ---- the kept list ------------------------------------------------------------------------------------------------ */

/* Every minute: a list that changed goes to the flash, in a process of its own because that takes seconds. In memory it is
 * only while rmc-urlfilter does not run or has no list, as with a controller that has yet to download one. */
static pid_t writer;
static uint32_t write_after, read_after;        /* not before this, when not 0 */

/* A flash that does not take the list is not worn out with it: three tries, then one a day. */
static void writer_ended(int status)
{
    static int failed;
    writer = 0;
    if (WIFEXITED(status) && !WEXITSTATUS(status)) { failed = 0; write_after = read_after = 0; return; }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 2) { write_after = (now_s() + 3600) | 1; return; }
    write_after = ++failed < 3 ? 0 : (now_s() + 86400) | 1;
}

static void look_after_list(void)
{
    int blocks = 0;
    if (!kept_path || writer > 0) return;
    for (int i = 0; i < npolicies; i++) blocks |= policies[i].ncats;
    if (!blocks) { keep_unload(); return; }
    if (access(filter_sock, F_OK) || access(filter_file, F_OK)) {
        if (keep_loaded() || access(kept_path, F_OK) || (read_after && (int32_t)(now_s() - read_after) < 0)) return;
        /* All of it is read to know: not every minute for one that is not whole. */
        if (keep_load(kept_path)) read_after = (now_s() + 3600) | 1;
        else syslog(LOG_INFO, "rmc-urlfilter has no list: blocking by the kept list");
        return;
    }
    keep_unload();
    if ((write_after && (int32_t)(now_s() - write_after) < 0) || !keep_due(filter_file, kept_path, RADIUS_FLASH)) return;
    writer = fork();
    if (writer) return;
    /* It ends with this process, which is stopped before an upgrade. */
    signal(SIGTERM, SIG_DFL);
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() == 1) _exit(2);
    int r = keep_store(filter_file, kept_path, RADIUS_FLASH);
    _exit(r > 0 ? 2 : r ? 1 : 0);
}

/* ---- main --------------------------------------------------------------------------------------------------------- */

static void on_signal(int s) { if (s == SIGHUP) reload = 1; else stop = 1; }

#ifndef DPI_TEST
int main(int argc, char **argv)
{
    int foreground = 0, interval = 300, opt;
    while ((opt = getopt(argc, argv, "fvc:s:r:x:i:k:")) != -1)
        switch (opt) {
        case 'f': foreground = 1; break;
        case 'v': verbose = 1; break;
        case 'c': conf_path = optarg; break;
        case 's': filter_sock = optarg; break;
        case 'r': report_path = optarg; break;
        case 'x': upload = optarg; break;
        case 'i': interval = atoi(optarg); break;
        case 'k': kept_path = optarg; break;
        default: conf_path = NULL; optind = argc; break;
        }
    if (!conf_path) { fprintf(stderr, "usage: %s [-f] [-v] -c config [-s socket] [-r report] [-x program] [-i seconds] [-k file]\n", argv[0]); return 2; }
    openlog("rmc-dpi", LOG_PID, LOG_DAEMON);
    if (load_config()) return 1;

    proc_fd = open("/proc/" DPI_PROC, O_RDWR | O_CLOEXEC);
    if (proc_fd < 0) { perror("/proc/" DPI_PROC); return 1; }
    raw_fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);        /* sends; hears nothing */
    int in_fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(DPI_ETHERTYPE));
    struct sockaddr_ll at = { .sll_family = AF_PACKET, .sll_protocol = htons(DPI_ETHERTYPE), .sll_ifindex = (int)if_nametoindex("lo") };
    if (raw_fd < 0 || in_fd < 0 || bind(in_fd, (struct sockaddr *)&at, sizeof at)) { perror("packet socket"); return 1; }
    ask_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un me = { .sun_family = AF_UNIX };
    snprintf(me.sun_path, sizeof me.sun_path, "/tmp/.rmc-dpi.%d", (int)getpid());
    unlink(me.sun_path);
    if (ask_fd < 0 || bind(ask_fd, (struct sockaddr *)&me, sizeof me)) { perror(me.sun_path); return 1; }

    if (!foreground && daemon(0, 0)) { perror("daemon"); return 1; }
    struct sigaction sa = { .sa_handler = on_signal };
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    uint32_t networks = 0, flows = 0, list = 0, report = now_s() + (uint32_t)interval;
    int first = 1;
    while (!stop) {
        unsigned char b[2048];
        uint32_t now = now_s();
        if (reload) { reload = 0; load_config(); first = 1; }
        if (first || now - networks >= 5) { find_networks(first); networks = now; first = 0; }
        if (now - flows >= 2) { read_flows(); flows = now; }
        if ((int32_t)(now - report) >= 0) { write_report(); report = now + (uint32_t)interval; }
        int status;
        for (pid_t p; (p = waitpid(-1, &status, WNOHANG)) > 0; ) if (p == writer) writer_ended(status);
        if (!list || now - list >= 60) { look_after_list(); list = now; }
        struct pollfd p = { in_fd, POLLIN, 0 };
        if (poll(&p, 1, 1000) != 1) continue;
        ssize_t n = recv(in_fd, b, sizeof b, MSG_DONTWAIT);
        if (n > 0) take_frame(b, (size_t)n);
    }
    for (uint32_t i = 0; i < DPI_WLANS; i++) command(DPI_NET, i, 0, NULL);
    if (writer > 0) { kill(writer, SIGKILL); waitpid(writer, NULL, 0); }
    unlink(me.sun_path);
    return 0;
}
#endif
