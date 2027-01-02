// SPDX-License-Identifier: MIT
/*
 * rmc-ftbridge.c - SmartZone (3.6.2..7.x) <-> ZD/Unleashed RFT1 802.11r key bridge.
 *
 * Attaches transparently between SZ hostapd and /usr/sbin/ftroamd by renaming their
 * AF_UNIX SOCK_DGRAM IPC sockets to *.rmc_real and proxying datagrams in both directions:
 *   - ftroamd -> hostapd: injects controller_mac as a virtual FT neighbor (msg_type 1).
 *   - hostapd -> ftroamd: captures PMKR1_UPDATE entries destined for controller_mac,
 *     broadcasts encrypted RFT1 FT_MSG_PMKR1 (UDP 12239) to ZD/UL peers, strips the
 *     virtual neighbor entry before forwarding real SZ neighbors to ftroamd; broadcasts
 *     FT_MSG_LEFT on STA_LEAVE (msg_type 6).
 *   - RFT1 UDP 12239 -> hostapd: validates peer/replay/CCM/freshness, derives PMK-R1
 *     (r0kh = controller_mac, r1kh = wlan.bssid), and injects PMKR1_UPDATE directly
 *     into /var/run/ftroam_ipc.<wlan>.rmc_real.
 *
 * Cleanly restores every renamed socket on SIGTERM/SIGINT; reloads config on SIGHUP.
 */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "ftbridge_crypto.h"

#define RFT1_PORT        12239
#define RFT1_HDR_LEN        18
#define RFT1_TAG_LEN        16
#define RFT1_VER             1
#define FT_MSG_KEY           1
#define FT_MSG_LEFT          2
#define FT_MSG_SYNC_REQ      3
#define FT_MSG_PMKR1         4
#define FT_KEY_PT_LEN       85
#define FT_PMKR1_PT_LEN    150
#define FT_LEFT_PT_LEN      11
#define FT_SYNC_PT_LEN       5
#define FT_MAX_TTL_S     43200u
#define FT_MIN_WALL 1700000000u
#define FT_MAX_SKEW_S       60u
#define FT_SYNC_COOL_S       5

#define MAX_PEERS           64
#define MAX_WLANS           48
#define MAX_NBRS            40
#define MAX_CACHE          128
#define IPC_BUF_SIZE     10240
#define LOCAL_NBR_LEN     1460
#define NBR_ENTRY_LEN       36
#define PMKR1_HDR_LEN       88

#define PROTO_36            36 /* entry 204 B (total 292 B for N=1) */
#define PROTO_52            52 /* entry  92 B (total 180 B for N=1) */
#define PROTO_61            61 /* entry 128 B (total 216 B for N=1) */

#define IPC_MSG_WLAN_CFG     0
#define IPC_MSG_LOCAL_NBR    1
#define IPC_MSG_PMKR1_UPD    3
#define IPC_MSG_STA_LEAVE    6

struct nbr_entry {
    uint8_t bssid[6];
    uint8_t ap_mac[6];
    uint32_t ipmode; /* host endian: 1 = IPv4 */
    uint32_t ipv4;   /* network byte order */
    uint8_t ipv6[16];
};

struct peer_state {
    int used;
    uint8_t mac[6];
    uint8_t boot_id[3];
    uint32_t max_seq;
    uint64_t win;
    time_t last_sync;
};

struct r1_cache_entry {
    int used;
    uint8_t sta[6];
    uint8_t mdid[2];
    uint8_t ssid_len;
    char ssid[32];
    uint16_t vlan;
    uint8_t pmk_r1[32];
    uint8_t r1_name[16];
    uint8_t r0kh_len;
    uint8_t r0kh[48];
    uint32_t exp_wall;
};

struct sock_proxy {
    int fd;
    ino_t ino;
    char path[108];
    char real_path[108];
    int active;
};

struct wlan_ctx {
    int used;
    char ifname[17];
    char ssid[32];
    uint8_t ssid_len;
    uint8_t bssid[6];
    uint8_t mdid[2]; /* LE bytes as on air (MDE[2..3]) */
    int has_ft;
    int has_bssid;
    struct sock_proxy to_hapd;     /* /var/run/ftroam_ipc.<wlan> */
    struct sock_proxy to_ftroamd;  /* /var/run/ftroamd_ipc.<wlan> */
    int nbr_count;
    struct nbr_entry nbrs[MAX_NBRS];
    int nbr_injected;
};

struct bridge_cfg {
    uint8_t controller_mac[6];
    int has_controller_mac;
    uint8_t ft_secret[16];
    int has_secret;
    uint8_t ap_mac[6];
    int has_ap_mac;
    uint32_t peers[MAX_PEERS];
    int peer_count;
    int proto; /* 0=auto, PROTO_36, PROTO_52, PROTO_61 */
};

struct bridge_app {
    char conf_path[256];
    char run_dir[192];
    char version_path[256];
    uint16_t udp_port;
    int debug;
    int foreground;
    struct bridge_cfg cfg;
    int active_proto;
    int udp_fd;
    uint8_t boot_id[3];
    uint32_t tx_seq;
    struct sock_proxy global_ftroamd; /* /var/run/ftroamd_ipc */
    struct wlan_ctx wlans[MAX_WLANS];
    struct peer_state seen[MAX_PEERS];
    struct r1_cache_entry cache[MAX_CACHE];
    time_t last_scan;
};

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload = 0;
static int g_debug = 1;

static void on_sigterm(int sig) { (void)sig; g_stop = 1; }
static void on_sighup(int sig) { (void)sig; g_reload = 1; }

static void blog(int level, const char *fmt, ...)
{
    va_list ap;
    if (level > g_debug)
        return;
    fprintf(stderr, "rmc-ftbridge: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void wr_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static uint16_t rd_be16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }

static uint32_t rd_u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint16_t rd_u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static void wr_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void wr_u16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }

static uint32_t now_wall(void)
{
    time_t t = time(NULL);
    return t < (time_t)FT_MIN_WALL ? 0u : (uint32_t)t;
}

static int parse_hex(const char *s, uint8_t *out, size_t want)
{
    size_t i = 0;
    while (i < want) {
        int hi, lo;
        char c0 = *s++;
        if (c0 == ':' || c0 == '-') continue;
        if (!c0 || !*s) return -1;
        char c1 = *s++;
        if (c0 >= '0' && c0 <= '9') hi = c0 - '0';
        else if (c0 >= 'a' && c0 <= 'f') hi = c0 - 'a' + 10;
        else if (c0 >= 'A' && c0 <= 'F') hi = c0 - 'A' + 10;
        else return -1;
        if (c1 >= '0' && c1 <= '9') lo = c1 - '0';
        else if (c1 >= 'a' && c1 <= 'f') lo = c1 - 'a' + 10;
        else if (c1 >= 'A' && c1 <= 'F') lo = c1 - 'A' + 10;
        else return -1;
        out[i++] = (uint8_t)((hi << 4) | lo);
    }
    return *s == '\0' ? 0 : -1;
}

static int detect_proto(const char *version_path)
{
    FILE *f = fopen(version_path, "r");
    char line[128];
    int major = 6;
    if (!f)
        return PROTO_61;
    if (fgets(line, sizeof(line), f)) {
        int m = atoi(line);
        if (m > 0) major = m;
    }
    fclose(f);
    if (major < 5) return PROTO_36;
    if (major == 5) return PROTO_52;
    return PROTO_61;
}

static size_t entry_stride_for(int proto)
{
    if (proto == PROTO_36) return 204;
    if (proto == PROTO_52) return 92;
    return 128;
}

static int proto_from_stride(size_t stride)
{
    if (stride == 204) return PROTO_36;
    if (stride == 92) return PROTO_52;
    if (stride == 128) return PROTO_61;
    return 0;
}

static int load_config(struct bridge_app *app)
{
    struct bridge_cfg nc;
    FILE *f;
    char line[256];
    int secret_changed = 0;

    memset(&nc, 0, sizeof(nc));
    f = fopen(app->conf_path, "r");
    if (!f) {
        blog(0, "cannot open config %s: %s", app->conf_path, strerror(errno));
        return -1;
    }
    while (fgets(line, sizeof(line), f)) {
        char *eq, *k, *v;
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r' || line[len - 1] == ' ' || line[len - 1] == '\t'))
            line[--len] = '\0';
        k = line;
        while (*k == ' ' || *k == '\t') k++;
        if (!*k || *k == '#') continue;
        eq = strchr(k, '=');
        if (!eq) continue;
        *eq = '\0';
        v = eq + 1;
        while (*v == ' ' || *v == '\t') v++;

        if (strcmp(k, "controller_mac") == 0) {
            nc.has_controller_mac = (parse_hex(v, nc.controller_mac, 6) == 0);
        } else if (strcmp(k, "ft_secret") == 0) {
            nc.has_secret = (parse_hex(v, nc.ft_secret, 16) == 0);
        } else if (strcmp(k, "ap_mac") == 0) {
            nc.has_ap_mac = (parse_hex(v, nc.ap_mac, 6) == 0);
        } else if (strcmp(k, "peer") == 0) {
            struct in_addr addr;
            if (nc.peer_count < MAX_PEERS && inet_pton(AF_INET, v, &addr) == 1)
                nc.peers[nc.peer_count++] = addr.s_addr;
        } else if (strcmp(k, "proto") == 0) {
            if (strcmp(v, "36") == 0) nc.proto = PROTO_36;
            else if (strcmp(v, "52") == 0) nc.proto = PROTO_52;
            else if (strcmp(v, "61") == 0) nc.proto = PROTO_61;
            else nc.proto = 0;
        }
    }
    fclose(f);
    if (!nc.has_controller_mac || !nc.has_secret) {
        blog(0, "config missing controller_mac or ft_secret");
        ft_secure_zero(&nc, sizeof(nc));
        return -1;
    }
    if (app->cfg.has_secret && memcmp(app->cfg.ft_secret, nc.ft_secret, 16) != 0)
        secret_changed = 1;
    ft_secure_zero(&app->cfg, sizeof(app->cfg));
    app->cfg = nc;
    ft_secure_zero(&nc, sizeof(nc));
    app->active_proto = app->cfg.proto ? app->cfg.proto : detect_proto(app->version_path);
    if (secret_changed) {
        ft_secure_zero(app->cache, sizeof(app->cache));
        ft_secure_zero(app->seen, sizeof(app->seen));
    }
    blog(1, "loaded config: proto=%d peers=%d", app->active_proto, app->cfg.peer_count);
    return 0;
}

/* ---- RFT1 protocol ---- */

static int peer_allowed(const struct bridge_app *app, uint32_t ip_n)
{
    int i;
    for (i = 0; i < app->cfg.peer_count; i++)
        if (app->cfg.peers[i] == ip_n)
            return 1;
    return 0;
}

static struct peer_state *peer_find(struct bridge_app *app, const uint8_t mac[6], int create)
{
    struct peer_state *slot = NULL;
    int i;
    for (i = 0; i < MAX_PEERS; i++) {
        if (app->seen[i].used && memcmp(app->seen[i].mac, mac, 6) == 0)
            return &app->seen[i];
        if (create && !slot && !app->seen[i].used)
            slot = &app->seen[i];
    }
    if (create && !slot) slot = &app->seen[0];
    return slot;
}

static int replay_check(const struct peer_state *st, const uint8_t boot_id[3], uint32_t seq)
{
    if (seq == 0) return -1;
    if (!st || !st->used || memcmp(st->boot_id, boot_id, 3) != 0) return 0;
    if (seq > st->max_seq) return 0;
    if ((uint64_t)st->max_seq - (uint64_t)seq >= 64) return -1;
    if (st->win & (1ULL << (st->max_seq - seq))) return -1;
    return 0;
}

static void replay_accept(struct bridge_app *app, const uint8_t mac[6], const uint8_t boot_id[3], uint32_t seq)
{
    struct peer_state *st = peer_find(app, mac, 1);
    if (!st) return;
    if (!st->used || memcmp(st->mac, mac, 6) != 0 || memcmp(st->boot_id, boot_id, 3) != 0) {
        memset(st, 0, sizeof(*st));
        st->used = 1;
        memcpy(st->mac, mac, 6);
        memcpy(st->boot_id, boot_id, 3);
        st->max_seq = seq;
        st->win = 1ULL;
        return;
    }
    if (seq > st->max_seq) {
        uint32_t diff = seq - st->max_seq;
        st->win = diff >= 64 ? 1ULL : ((st->win << diff) | 1ULL);
        st->max_seq = seq;
    } else {
        st->win |= 1ULL << (st->max_seq - seq);
    }
}

static int wall_within_skew(uint32_t msg_wall, uint32_t cur)
{
    if (msg_wall < FT_MIN_WALL || cur < FT_MIN_WALL) return 1;
    if (msg_wall > cur + FT_MAX_SKEW_S) return 0;
    if (cur > msg_wall + FT_MAX_SKEW_S) return 0;
    return 1;
}

static void rft1_send_to(struct bridge_app *app, uint32_t dst_ip_n, const uint8_t *plain, size_t plen)
{
    uint8_t pkt[RFT1_HDR_LEN + FT_PMKR1_PT_LEN + RFT1_TAG_LEN];
    struct sockaddr_in dst;
    size_t total = RFT1_HDR_LEN + plen + RFT1_TAG_LEN;
    if (app->udp_fd < 0 || !app->cfg.has_secret || plen == 0 || plen > FT_PMKR1_PT_LEN)
        return;
    if (app->tx_seq == 0 && (app->boot_id[0] | app->boot_id[1] | app->boot_id[2]) == 0)
        (void)ft_rand_bytes(app->boot_id, 3);
    app->tx_seq++;
    if (app->tx_seq == 0) {
        (void)ft_rand_bytes(app->boot_id, 3);
        app->tx_seq = 1;
    }
    memcpy(pkt, "RFT1", 4);
    pkt[4] = RFT1_VER;
    memcpy(pkt + 5, app->cfg.ap_mac, 6);
    memcpy(pkt + 11, app->boot_id, 3);
    wr_be32(pkt + 14, app->tx_seq);
    if (ft_aes_ccm_encrypt(app->cfg.ft_secret, pkt + 5, pkt, RFT1_HDR_LEN,
                           plain, plen, pkt + RFT1_HDR_LEN, RFT1_TAG_LEN) != 0)
        return;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = dst_ip_n;
    dst.sin_port = htons(app->udp_port);
    (void)sendto(app->udp_fd, pkt, total, 0, (const struct sockaddr *)&dst, sizeof(dst));
}

static void rft1_send_all(struct bridge_app *app, const uint8_t *plain, size_t plen)
{
    int i;
    for (i = 0; i < app->cfg.peer_count; i++)
        rft1_send_to(app, app->cfg.peers[i], plain, plen);
}

static void rft1_send_sync_req(struct bridge_app *app)
{
    uint8_t pt[FT_SYNC_PT_LEN];
    pt[0] = FT_MSG_SYNC_REQ;
    wr_be32(pt + 1, now_wall());
    rft1_send_all(app, pt, sizeof(pt));
}

static void rft1_send_left(struct bridge_app *app, const uint8_t sta[6])
{
    uint8_t pt[FT_LEFT_PT_LEN];
    pt[0] = FT_MSG_LEFT;
    wr_be32(pt + 1, now_wall());
    memcpy(pt + 5, sta, 6);
    rft1_send_all(app, pt, sizeof(pt));
}

static void encode_pmkr1_pt(const struct r1_cache_entry *e, uint32_t cur_wall, uint8_t pt[FT_PMKR1_PT_LEN])
{
    uint32_t ttl_s = FT_MAX_TTL_S;
    if (cur_wall >= FT_MIN_WALL && e->exp_wall >= FT_MIN_WALL)
        ttl_s = e->exp_wall > cur_wall ? e->exp_wall - cur_wall : 0;
    if (ttl_s > FT_MAX_TTL_S) ttl_s = FT_MAX_TTL_S;
    memset(pt, 0, FT_PMKR1_PT_LEN);
    pt[0] = FT_MSG_PMKR1;
    wr_be32(pt + 1, cur_wall);
    memcpy(pt + 5, e->sta, 6);
    memcpy(pt + 11, e->mdid, 2);
    pt[13] = 0; /* any matching FT AKM */
    pt[14] = e->ssid_len;
    wr_be16(pt + 15, e->vlan);
    wr_be32(pt + 17, ttl_s);
    memcpy(pt + 21, e->ssid, e->ssid_len);
    memcpy(pt + 53, e->pmk_r1, 32);
    memcpy(pt + 85, e->r1_name, 16);
    pt[101] = e->r0kh_len;
    memcpy(pt + 102, e->r0kh, e->r0kh_len);
}

static void cache_put_r1(struct bridge_app *app, const struct r1_cache_entry *in)
{
    struct r1_cache_entry *slot = NULL;
    int i;
    for (i = 0; i < MAX_CACHE; i++) {
        struct r1_cache_entry *c = &app->cache[i];
        if (c->used && memcmp(c->sta, in->sta, 6) == 0 &&
            c->ssid_len == in->ssid_len && memcmp(c->ssid, in->ssid, in->ssid_len) == 0 &&
            c->r0kh_len == in->r0kh_len && memcmp(c->r0kh, in->r0kh, in->r0kh_len) == 0) {
            slot = c;
            break;
        }
        if (!slot || (slot->used && (!c->used || c->exp_wall < slot->exp_wall)))
            slot = c;
    }
    if (!slot) return;
    ft_secure_zero(slot, sizeof(*slot));
    *slot = *in;
    slot->used = 1;
}

/* ---- UNIX socket proxy helpers ---- */

static int make_dgram_unix(const char *path, ino_t *ino_out)
{
    struct sockaddr_un un;
    struct stat st;
    int fd, flags;
    if (strlen(path) >= sizeof(un.sun_path))
        return -1;
    fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    (void)unlink(path);
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    strncpy(un.sun_path, path, sizeof(un.sun_path) - 1);
    if (bind(fd, (const struct sockaddr *)&un, sizeof(un)) < 0) {
        blog(0, "bind %s failed: %s", path, strerror(errno));
        close(fd);
        return -1;
    }
    (void)chmod(path, 0755);
    flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    if (ino_out && stat(path, &st) == 0)
        *ino_out = st.st_ino;
    return fd;
}

static int send_unix(int fd, const char *dst_path, const void *buf, size_t len)
{
    struct sockaddr_un un;
    if (fd < 0 || strlen(dst_path) >= sizeof(un.sun_path))
        return -1;
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    strncpy(un.sun_path, dst_path, sizeof(un.sun_path) - 1);
    return sendto(fd, buf, len, 0, (const struct sockaddr *)&un, sizeof(un)) < 0 ? -1 : 0;
}

static int proxy_attach(struct sock_proxy *p, const char *orig_path)
{
    struct stat st;
    char real[108];
    int n;

    n = snprintf(real, sizeof(real), "%s.rmc_real", orig_path);
    if (n <= 0 || (size_t)n >= sizeof(real))
        return -1;

    if (p->active && p->fd >= 0) {
        if (stat(orig_path, &st) == 0 && st.st_ino == p->ino)
            return 0; /* still our socket */
        blog(1, "socket %s recreated; re-attaching proxy", orig_path);
        close(p->fd);
        p->fd = -1;
        p->active = 0;
    }

    if (stat(orig_path, &st) != 0 || !S_ISSOCK(st.st_mode))
        return 0; /* not present yet */

    if (rename(orig_path, real) != 0) {
        blog(0, "rename %s -> %s failed: %s", orig_path, real, strerror(errno));
        return -1;
    }
    strncpy(p->path, orig_path, sizeof(p->path) - 1);
    strncpy(p->real_path, real, sizeof(p->real_path) - 1);
    p->fd = make_dgram_unix(orig_path, &p->ino);
    if (p->fd < 0) {
        (void)rename(real, orig_path);
        return -1;
    }
    p->active = 1;
    blog(1, "proxying %s <-> %s", p->path, p->real_path);
    return 1;
}

static void proxy_restore(struct sock_proxy *p)
{
    struct stat st;
    if (!p->active) return;
    if (p->fd >= 0) {
        close(p->fd);
        p->fd = -1;
    }
    if (stat(p->path, &st) == 0 && st.st_ino == p->ino)
        (void)unlink(p->path);
    if (stat(p->real_path, &st) == 0)
        (void)rename(p->real_path, p->path);
    blog(2, "restored %s", p->path);
    p->active = 0;
    p->ino = 0;
}

/* ---- SZ IPC encoding / decoding ---- */

static void send_augmented_nbrs(struct bridge_app *app, struct wlan_ctx *w)
{
    uint8_t msg[LOCAL_NBR_LEN];
    int n = 0, i, have_ctrl = 0;
    if (!w->to_hapd.active || !w->to_ftroamd.active)
        return;
    memset(msg, 0, sizeof(msg));
    wr_u32(msg + 0, IPC_MSG_LOCAL_NBR);
    wr_u32(msg + 4, LOCAL_NBR_LEN);
    for (i = 0; i < w->nbr_count && n < MAX_NBRS; i++) {
        uint8_t *e = msg + 16 + (size_t)n * NBR_ENTRY_LEN;
        if (memcmp(w->nbrs[i].bssid, app->cfg.controller_mac, 6) == 0)
            have_ctrl = 1;
        memcpy(e + 0, w->nbrs[i].bssid, 6);
        memcpy(e + 6, w->nbrs[i].ap_mac, 6);
        wr_u32(e + 12, w->nbrs[i].ipmode);
        memcpy(e + 16, &w->nbrs[i].ipv4, 4);
        memcpy(e + 20, w->nbrs[i].ipv6, 16);
        n++;
    }
    if (!have_ctrl && n < MAX_NBRS) {
        uint8_t *e = msg + 16 + (size_t)n * NBR_ENTRY_LEN;
        uint32_t loop_ip = htonl(INADDR_LOOPBACK);
        memcpy(e + 0, app->cfg.controller_mac, 6);
        memcpy(e + 6, app->cfg.controller_mac, 6);
        wr_u32(e + 12, 1);
        memcpy(e + 16, &loop_ip, 4);
        n++;
    }
    wr_u32(msg + 1456, (uint32_t)n);
    if (send_unix(w->to_ftroamd.fd, w->to_hapd.real_path, msg, sizeof(msg)) == 0) {
        w->nbr_injected = 1;
        blog(2, "injected %d nbrs (incl controller_mac) to %s", n, w->ifname);
    }
}

static void inject_pmkr1_to_hostapd(struct bridge_app *app, struct wlan_ctx *w,
                                    const uint8_t sta[6], const uint8_t pmk_r1[32],
                                    const uint8_t r1_name[16], uint16_t vlan, uint32_t ttl_s)
{
    uint8_t msg[PMKR1_HDR_LEN + 204];
    size_t stride = entry_stride_for(app->active_proto);
    size_t total = PMKR1_HDR_LEN + stride;
    uint8_t *e = msg + PMKR1_HDR_LEN;
    uint32_t loop_ip = htonl(INADDR_LOOPBACK);

    if (!w->to_hapd.active || !w->to_ftroamd.active || !w->has_bssid)
        return;
    memset(msg, 0, sizeof(msg));
    wr_u32(msg + 0, IPC_MSG_PMKR1_UPD);
    wr_u32(msg + 4, (uint32_t)total);
    memcpy(msg + 8, sta, 6);
    memcpy(msg + 14, app->cfg.controller_mac, 6); /* r0kh_bssid */
    memcpy(msg + 20, app->cfg.controller_mac, 6); /* r0kh_id (6 bytes binary) */
    memcpy(msg + 68, w->bssid, 6);                /* r1kh_id */
    wr_u32(msg + 76, 6);                          /* r0kh_id_len */
    wr_u32(msg + 80, 0);                          /* update_type = full PMKR1 */
    wr_u32(msg + 84, 1);                          /* num_entries = 1 */

    memcpy(e + 0, w->bssid, 6);
    memcpy(e + 6, app->cfg.ap_mac, 6);
    wr_u32(e + 12, 1);
    memcpy(e + 16, &loop_ip, 4);
    memcpy(e + 36, pmk_r1, 32);

    uint32_t cur = now_wall();
    uint32_t exp = (cur >= FT_MIN_WALL && ttl_s > 0) ? cur + ttl_s : 0u;
    if (app->active_proto == PROTO_61) {
        wr_u32(e + 100, 32);
        memcpy(e + 104, r1_name, 16);
        wr_u16(e + 120, vlan);
        wr_u32(e + 124, exp);
    } else if (app->active_proto == PROTO_52) {
        memcpy(e + 68, r1_name, 16);
        wr_u16(e + 84, vlan);
        wr_u32(e + 88, exp);
    } else {
        memcpy(e + 68, r1_name, 16);
        wr_u16(e + 84, vlan);
        wr_u32(e + 200, exp);
    }
    if (send_unix(w->to_ftroamd.fd, w->to_hapd.real_path, msg, total) == 0)
        blog(2, "injected PMKR1 to %s proto=%d ttl=%us", w->ifname, app->active_proto, (unsigned)ttl_s);
    ft_secure_zero(msg, sizeof(msg));
}

static struct wlan_ctx *wlan_find(struct bridge_app *app, const char *ifname, int create)
{
    struct wlan_ctx *slot = NULL;
    int i;
    for (i = 0; i < MAX_WLANS; i++) {
        if (app->wlans[i].used && strcmp(app->wlans[i].ifname, ifname) == 0)
            return &app->wlans[i];
        if (create && !slot && !app->wlans[i].used)
            slot = &app->wlans[i];
    }
    if (create && slot) {
        memset(slot, 0, sizeof(*slot));
        slot->used = 1;
        slot->to_hapd.fd = -1;
        slot->to_ftroamd.fd = -1;
        strncpy(slot->ifname, ifname, sizeof(slot->ifname) - 1);
    }
    return create ? slot : NULL;
}

static int get_if_hwaddr(const char *ifname, uint8_t mac[6])
{
    struct ifreq ifr;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
        close(fd);
        return -1;
    }
    close(fd);
    memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
    return 0;
}

static void parse_hostapd_conf(struct bridge_app *app, const char *path)
{
    FILE *f = fopen(path, "r");
    char line[256], ifname[17] = "", ssid[33] = "";
    int ft = 0;
    uint16_t mdid = 0;
    if (!f) return;
    while (fgets(line, sizeof(line), f)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';
        if (strncmp(line, "interface=", 10) == 0)
            strncpy(ifname, line + 10, sizeof(ifname) - 1);
        else if (strncmp(line, "ssid=", 5) == 0)
            strncpy(ssid, line + 5, sizeof(ssid) - 1);
        else if (strcmp(line, "ieee80211r=1") == 0)
            ft = 1;
        else if (strncmp(line, "mobility_domain=", 16) == 0)
            mdid = (uint16_t)atoi(line + 16);
    }
    fclose(f);
    if (!ft || !ifname[0] || !ssid[0])
        return;
    struct wlan_ctx *w = wlan_find(app, ifname, 1);
    if (!w) return;
    w->has_ft = 1;
    w->ssid_len = (uint8_t)(strlen(ssid) > 32 ? 32 : strlen(ssid));
    memcpy(w->ssid, ssid, w->ssid_len);
    wr_u16(w->mdid, mdid);
    if (!w->has_bssid && get_if_hwaddr(ifname, w->bssid) == 0)
        w->has_bssid = 1;
}

static void scan_wlans_and_attach(struct bridge_app *app)
{
    DIR *d;
    struct dirent *de;
    char path[256];
    int i;

    if (proxy_attach(&app->global_ftroamd, (snprintf(path, sizeof(path), "%s/ftroamd_ipc", app->run_dir), path)) > 0)
        blog(1, "attached global ftroamd_ipc");

    d = opendir(app->run_dir);
    if (d) {
        while ((de = readdir(d)) != NULL) {
            if (strncmp(de->d_name, "hostapd.conf.wlan", 17) == 0) {
                snprintf(path, sizeof(path), "%s/%s", app->run_dir, de->d_name);
                parse_hostapd_conf(app, path);
            }
        }
        closedir(d);
    }

    for (i = 0; i < MAX_WLANS; i++) {
        struct wlan_ctx *w = &app->wlans[i];
        int a1, a2;
        if (!w->used || !w->has_ft) continue;
        snprintf(path, sizeof(path), "%s/ftroam_ipc.%s", app->run_dir, w->ifname);
        a1 = proxy_attach(&w->to_hapd, path);
        snprintf(path, sizeof(path), "%s/ftroamd_ipc.%s", app->run_dir, w->ifname);
        a2 = proxy_attach(&w->to_ftroamd, path);
        if ((a1 > 0 || a2 > 0 || !w->nbr_injected) && w->to_hapd.active && w->to_ftroamd.active)
            send_augmented_nbrs(app, w);
    }
}

/* ---- Message forwarding ---- */

static void handle_from_ftroamd(struct bridge_app *app, struct wlan_ctx *w)
{
    uint8_t buf[IPC_BUF_SIZE];
    ssize_t n;
    while ((n = recvfrom(w->to_hapd.fd, buf, sizeof(buf), 0, NULL, NULL)) > 0) {
        if (n >= 8 && rd_u32(buf) == IPC_MSG_LOCAL_NBR && n >= LOCAL_NBR_LEN) {
            uint32_t cnt = rd_u32(buf + 1456);
            uint32_t i;
            if (cnt > MAX_NBRS) cnt = MAX_NBRS;
            w->nbr_count = 0;
            for (i = 0; i < cnt; i++) {
                const uint8_t *e = buf + 16 + (size_t)i * NBR_ENTRY_LEN;
                struct nbr_entry *dst;
                if (memcmp(e, app->cfg.controller_mac, 6) == 0)
                    continue;
                dst = &w->nbrs[w->nbr_count++];
                memcpy(dst->bssid, e + 0, 6);
                memcpy(dst->ap_mac, e + 6, 6);
                dst->ipmode = rd_u32(e + 12);
                memcpy(&dst->ipv4, e + 16, 4);
                memcpy(dst->ipv6, e + 20, 16);
            }
            send_augmented_nbrs(app, w);
        } else {
            (void)send_unix(w->to_ftroamd.fd, w->to_hapd.real_path, buf, (size_t)n);
        }
    }
}

static void handle_global_ftroamd(struct bridge_app *app)
{
    uint8_t buf[IPC_BUF_SIZE];
    ssize_t n;
    while ((n = recvfrom(app->global_ftroamd.fd, buf, sizeof(buf), 0, NULL, NULL)) > 0) {
        if (n >= 80 && rd_u32(buf) == IPC_MSG_WLAN_CFG) {
            char ifname[17];
            uint32_t slen = rd_u32(buf + 68);
            struct wlan_ctx *w;
            memcpy(ifname, buf + 8, 16);
            ifname[16] = '\0';
            if (ifname[0] && slen > 0 && slen <= 32) {
                w = wlan_find(app, ifname, 1);
                if (w) {
                    w->has_ft = 1;
                    w->has_bssid = 1;
                    memcpy(w->bssid, buf + 25, 6);
                    memcpy(w->mdid, buf + 31, 2);
                    w->ssid_len = (uint8_t)slen;
                    memcpy(w->ssid, buf + 33, slen);
                }
            }
        }
        (void)send_unix(app->global_ftroamd.fd, app->global_ftroamd.real_path, buf, (size_t)n);
    }
}

static void handle_from_hostapd(struct bridge_app *app, struct wlan_ctx *w)
{
    uint8_t buf[IPC_BUF_SIZE];
    ssize_t n;
    while ((n = recvfrom(w->to_ftroamd.fd, buf, sizeof(buf), 0, NULL, NULL)) > 0) {
        uint32_t mtype = n >= 4 ? rd_u32(buf) : 0xffffffffu;
        if (mtype == IPC_MSG_PMKR1_UPD && n >= PMKR1_HDR_LEN) {
            uint32_t upd_type = rd_u32(buf + 80);
            uint32_t num = rd_u32(buf + 84);
            uint32_t msg_len = rd_u32(buf + 4);
            if (msg_len > (uint32_t)n) msg_len = (uint32_t)n;
            if (upd_type == 0 && num > 0 && msg_len > PMKR1_HDR_LEN) {
                size_t stride = (msg_len - PMKR1_HDR_LEN) / num;
                int detected = proto_from_stride(stride);
                if (detected && msg_len == PMKR1_HDR_LEN + stride * num) {
                    uint8_t out[IPC_BUF_SIZE];
                    uint32_t i, kept = 0;
                    uint8_t r0kh_len = (uint8_t)rd_u32(buf + 76);
                    uint32_t cur = now_wall();
                    if (app->cfg.proto == 0)
                        app->active_proto = detected;
                    if (r0kh_len > 48) r0kh_len = 48;
                    memcpy(out, buf, PMKR1_HDR_LEN);
                    for (i = 0; i < num; i++) {
                        const uint8_t *e = buf + PMKR1_HDR_LEN + (size_t)i * stride;
                        if (memcmp(e, app->cfg.controller_mac, 6) == 0) {
                            uint32_t r1_len = detected == PROTO_61 ? rd_u32(e + 100) : 32;
                            const uint8_t *r1_name = detected == PROTO_61 ? e + 104 : e + 68;
                            uint16_t vlan = detected == PROTO_61 ? rd_u16(e + 120) : rd_u16(e + 84);
                            uint32_t raw_exp = detected == PROTO_61 ? rd_u32(e + 124)
                                             : detected == PROTO_52 ? rd_u32(e + 88)
                                             : rd_u32(e + 200);
                            uint32_t ttl;
                            uint32_t exp_wall;
                            if (raw_exp >= FT_MIN_WALL) {
                                exp_wall = raw_exp;
                                ttl = (cur >= FT_MIN_WALL && raw_exp > cur) ? (raw_exp - cur) : 0u;
                            } else {
                                ttl = raw_exp;
                                exp_wall = (cur >= FT_MIN_WALL && ttl > 0) ? (cur + ttl) : 0u;
                            }
                            if (ttl == 0 || ttl > FT_MAX_TTL_S) {
                                ttl = FT_MAX_TTL_S;
                                if (cur >= FT_MIN_WALL) exp_wall = cur + ttl;
                            }
                            if (r1_len == 32 && r0kh_len > 0 && w->ssid_len > 0) {
                                struct r1_cache_entry ce;
                                uint8_t pt[FT_PMKR1_PT_LEN];
                                memset(&ce, 0, sizeof(ce));
                                memcpy(ce.sta, buf + 8, 6);
                                memcpy(ce.mdid, w->mdid, 2);
                                ce.ssid_len = w->ssid_len;
                                memcpy(ce.ssid, w->ssid, w->ssid_len);
                                ce.vlan = vlan;
                                memcpy(ce.pmk_r1, e + 36, 32);
                                memcpy(ce.r1_name, r1_name, 16);
                                ce.r0kh_len = r0kh_len;
                                memcpy(ce.r0kh, buf + 20, r0kh_len);
                                ce.exp_wall = exp_wall;
                                cache_put_r1(app, &ce);
                                encode_pmkr1_pt(&ce, cur, pt);
                                rft1_send_all(app, pt, sizeof(pt));
                                ft_secure_zero(pt, sizeof(pt));
                                ft_secure_zero(&ce, sizeof(ce));
                                blog(2, "forwarded PMKR1 from %s to %d ZD/UL peers (r0kh_len=%u ttl=%us)",
                                     w->ifname, app->cfg.peer_count, (unsigned)r0kh_len, (unsigned)ttl);
                            }
                            continue; /* strip virtual controller_mac entry from ftroamd */
                        }
                        memcpy(out + PMKR1_HDR_LEN + (size_t)kept * stride, e, stride);
                        kept++;
                    }
                    if (kept > 0) {
                        uint32_t new_len = (uint32_t)(PMKR1_HDR_LEN + (size_t)kept * stride);
                        wr_u32(out + 4, new_len);
                        wr_u32(out + 84, kept);
                        (void)send_unix(w->to_hapd.fd, w->to_ftroamd.real_path, out, new_len);
                    }
                    ft_secure_zero(out, sizeof(out));
                    ft_secure_zero(buf, (size_t)n);
                    continue;
                }
            }
        } else if (mtype == IPC_MSG_STA_LEAVE && n >= 14) {
            rft1_send_left(app, buf + 8);
        }
        (void)send_unix(w->to_hapd.fd, w->to_ftroamd.real_path, buf, (size_t)n);
    }
}

static void handle_rft1_rx(struct bridge_app *app)
{
    uint8_t pkt[256], pt[FT_PMKR1_PT_LEN];
    struct sockaddr_in src;
    socklen_t sl;
    ssize_t n;
    uint32_t cur = now_wall();
    time_t now_s = time(NULL);

    for (;;) {
        uint8_t sender_mac[6], boot_id[3];
        uint32_t seq, msg_wall;
        struct peer_state *st;
        size_t plen;

        sl = sizeof(src);
        n = recvfrom(app->udp_fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&src, &sl);
        if (n <= 0) break;
        if (!peer_allowed(app, src.sin_addr.s_addr)) continue;
        if (n < RFT1_HDR_LEN + FT_SYNC_PT_LEN + RFT1_TAG_LEN ||
            n > RFT1_HDR_LEN + FT_PMKR1_PT_LEN + RFT1_TAG_LEN)
            continue;
        if (memcmp(pkt, "RFT1", 4) != 0 || pkt[4] != RFT1_VER) continue;
        memcpy(sender_mac, pkt + 5, 6);
        memcpy(boot_id, pkt + 11, 3);
        seq = rd_be32(pkt + 14);
        if (memcmp(sender_mac, app->cfg.ap_mac, 6) == 0) continue;
        st = peer_find(app, sender_mac, 0);
        if (replay_check(st, boot_id, seq) != 0) continue;

        plen = (size_t)n - RFT1_HDR_LEN - RFT1_TAG_LEN;
        if (ft_aes_ccm_decrypt(app->cfg.ft_secret, pkt + 5, pkt, RFT1_HDR_LEN,
                               pkt + RFT1_HDR_LEN, (size_t)n - RFT1_HDR_LEN,
                               pt, RFT1_TAG_LEN) != 0)
            continue;

        msg_wall = rd_be32(pt + 1);
        if (pt[0] == FT_MSG_KEY && plen == FT_KEY_PT_LEN) {
            uint8_t sta[6], mdid[2], ssid_len = pt[14];
            uint16_t vlan = rd_be16(pt + 15);
            uint32_t ttl_s = rd_be32(pt + 17);
            int i;
            if (ssid_len == 0 || ssid_len > 32 || ttl_s == 0 || ttl_s > FT_MAX_TTL_S)
                goto done;
            if (msg_wall >= FT_MIN_WALL && cur >= FT_MIN_WALL) {
                uint64_t exp_w = (uint64_t)msg_wall + (uint64_t)ttl_s;
                if (msg_wall > cur + FT_MAX_SKEW_S || exp_w <= (uint64_t)cur)
                    goto done;
                ttl_s = (uint32_t)(exp_w - (uint64_t)cur);
                if (ttl_s > FT_MAX_TTL_S) ttl_s = FT_MAX_TTL_S;
            }
            replay_accept(app, sender_mac, boot_id, seq);
            memcpy(sta, pt + 5, 6);
            memcpy(mdid, pt + 11, 2);
            for (i = 0; i < MAX_WLANS; i++) {
                struct wlan_ctx *w = &app->wlans[i];
                uint8_t r0_name[16], r1[32], r1_name[16];
                if (!w->used || !w->has_ft || !w->has_bssid || !w->to_hapd.active)
                    continue;
                if (w->ssid_len != ssid_len || memcmp(w->ssid, pt + 21, ssid_len) != 0 ||
                    memcmp(w->mdid, mdid, 2) != 0)
                    continue;
                if (ft_derive_r1(pt + 53, (const uint8_t *)w->ssid, w->ssid_len, mdid,
                                 app->cfg.controller_mac, 6, w->bssid, sta,
                                 r0_name, r1, r1_name) == 0) {
                    inject_pmkr1_to_hostapd(app, w, sta, r1, r1_name, vlan, ttl_s);
                    ft_secure_zero(r1, sizeof(r1));
                }
            }
        } else if (pt[0] == FT_MSG_SYNC_REQ && plen == FT_SYNC_PT_LEN) {
            int i;
            if (!wall_within_skew(msg_wall, cur)) goto done;
            replay_accept(app, sender_mac, boot_id, seq);
            st = peer_find(app, sender_mac, 0);
            if (st && st->last_sync && now_s < st->last_sync + FT_SYNC_COOL_S)
                goto done;
            if (st) st->last_sync = now_s;
            for (i = 0; i < MAX_CACHE; i++) {
                const struct r1_cache_entry *c = &app->cache[i];
                uint8_t reply[FT_PMKR1_PT_LEN];
                if (!c->used) continue;
                if (cur >= FT_MIN_WALL && c->exp_wall >= FT_MIN_WALL && c->exp_wall <= cur)
                    continue;
                encode_pmkr1_pt(c, cur, reply);
                rft1_send_to(app, src.sin_addr.s_addr, reply, sizeof(reply));
                ft_secure_zero(reply, sizeof(reply));
            }
        }
done:
        ft_secure_zero(pt, sizeof(pt));
    }
}

static void cleanup_all(struct bridge_app *app)
{
    int i;
    proxy_restore(&app->global_ftroamd);
    for (i = 0; i < MAX_WLANS; i++) {
        if (!app->wlans[i].used) continue;
        proxy_restore(&app->wlans[i].to_hapd);
        proxy_restore(&app->wlans[i].to_ftroamd);
    }
    if (app->udp_fd >= 0) {
        close(app->udp_fd);
        app->udp_fd = -1;
    }
    ft_secure_zero(app->cfg.ft_secret, sizeof(app->cfg.ft_secret));
    ft_secure_zero(app->cache, sizeof(app->cache));
}

int main(int argc, char **argv)
{
    struct bridge_app app;
    struct sockaddr_in bind_addr;
    const char *pid_path = NULL;
    int opt, yes = 1, flags;

    memset(&app, 0, sizeof(app));
    app.udp_fd = -1;
    app.global_ftroamd.fd = -1;
    strcpy(app.run_dir, "/var/run");
    strcpy(app.version_path, "/etc/version");
    app.udp_port = RFT1_PORT;

    while ((opt = getopt(argc, argv, "c:p:d:r:V:P:f")) != -1) {
        switch (opt) {
        case 'c': strncpy(app.conf_path, optarg, sizeof(app.conf_path) - 1); break;
        case 'p': pid_path = optarg; break;
        case 'd': g_debug = atoi(optarg); break;
        case 'r': strncpy(app.run_dir, optarg, sizeof(app.run_dir) - 1); break;
        case 'V': strncpy(app.version_path, optarg, sizeof(app.version_path) - 1); break;
        case 'P': app.udp_port = (uint16_t)atoi(optarg); break;
        case 'f': app.foreground = 1; break;
        default:
            fprintf(stderr, "usage: %s -c <conf> [-p <pid>] [-d <lvl>] [-r <rundir>] [-V <ver>] [-P <port>] [-f]\n", argv[0]);
            return 2;
        }
    }
    if (!app.conf_path[0]) {
        fprintf(stderr, "error: -c <conf> required\n");
        return 2;
    }
    if (load_config(&app) != 0)
        return 1;
    if (!app.cfg.has_ap_mac && get_if_hwaddr("br0", app.cfg.ap_mac) != 0)
        (void)ft_rand_bytes(app.cfg.ap_mac, 6);

    app.udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (app.udp_fd < 0) {
        blog(0, "udp socket failed: %s", strerror(errno));
        return 1;
    }
    (void)setsockopt(app.udp_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    flags = fcntl(app.udp_fd, F_GETFL, 0);
    if (flags >= 0) (void)fcntl(app.udp_fd, F_SETFL, flags | O_NONBLOCK);
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    bind_addr.sin_port = htons(app.udp_port);
    if (bind(app.udp_fd, (const struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
        blog(0, "udp bind %u failed: %s", (unsigned)app.udp_port, strerror(errno));
        cleanup_all(&app);
        return 1;
    }

    if (!app.foreground && daemon(0, 0) != 0) {
        blog(0, "daemon failed: %s", strerror(errno));
        cleanup_all(&app);
        return 1;
    }
    if (pid_path) {
        FILE *pf = fopen(pid_path, "w");
        if (pf) { fprintf(pf, "%d\n", (int)getpid()); fclose(pf); }
    }
    signal(SIGTERM, on_sigterm);
    signal(SIGINT, on_sigterm);
    signal(SIGHUP, on_sighup);
    signal(SIGPIPE, SIG_IGN);

    (void)ft_rand_bytes(app.boot_id, 3);
    scan_wlans_and_attach(&app);
    app.last_scan = time(NULL);
    rft1_send_sync_req(&app);

    while (!g_stop) {
        struct pollfd pfds[2 + 2 * MAX_WLANS];
        int pmap_wlan[2 + 2 * MAX_WLANS];
        int pmap_dir[2 + 2 * MAX_WLANS];
        int nfds = 0, i, rc;
        time_t now_s;

        if (g_reload) {
            g_reload = 0;
            (void)load_config(&app);
            for (i = 0; i < MAX_WLANS; i++)
                if (app.wlans[i].used && app.wlans[i].to_hapd.active && app.wlans[i].to_ftroamd.active)
                    send_augmented_nbrs(&app, &app.wlans[i]);
            rft1_send_sync_req(&app);
        }

        pfds[nfds].fd = app.udp_fd; pfds[nfds].events = POLLIN;
        pmap_wlan[nfds] = -1; pmap_dir[nfds] = 0; nfds++;
        if (app.global_ftroamd.active && app.global_ftroamd.fd >= 0) {
            pfds[nfds].fd = app.global_ftroamd.fd; pfds[nfds].events = POLLIN;
            pmap_wlan[nfds] = -1; pmap_dir[nfds] = 1; nfds++;
        }
        for (i = 0; i < MAX_WLANS; i++) {
            struct wlan_ctx *w = &app.wlans[i];
            if (!w->used) continue;
            if (w->to_hapd.active && w->to_hapd.fd >= 0) {
                pfds[nfds].fd = w->to_hapd.fd; pfds[nfds].events = POLLIN;
                pmap_wlan[nfds] = i; pmap_dir[nfds] = 2; nfds++;
            }
            if (w->to_ftroamd.active && w->to_ftroamd.fd >= 0) {
                pfds[nfds].fd = w->to_ftroamd.fd; pfds[nfds].events = POLLIN;
                pmap_wlan[nfds] = i; pmap_dir[nfds] = 3; nfds++;
            }
        }

        rc = poll(pfds, (nfds_t)nfds, 1000);
        if (rc > 0) {
            for (i = 0; i < nfds; i++) {
                if (!(pfds[i].revents & POLLIN)) continue;
                if (pmap_dir[i] == 0) handle_rft1_rx(&app);
                else if (pmap_dir[i] == 1) handle_global_ftroamd(&app);
                else if (pmap_dir[i] == 2) handle_from_ftroamd(&app, &app.wlans[pmap_wlan[i]]);
                else if (pmap_dir[i] == 3) handle_from_hostapd(&app, &app.wlans[pmap_wlan[i]]);
            }
        }
        now_s = time(NULL);
        if (now_s >= app.last_scan + 5) {
            app.last_scan = now_s;
            scan_wlans_and_attach(&app);
        }
    }

    cleanup_all(&app);
    if (pid_path) (void)unlink(pid_path);
    return 0;
}
