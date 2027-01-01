// SPDX-License-Identifier: MIT
/*
 * lwac_ft_peer.c - Encrypted AP-to-AP 802.11r key sync and stale-client eviction.
 *
 * Shares per-client FT-SAE / FT-802.1X PMK (xxkey) and notifies peer APs when a
 * client has joined elsewhere, using AES-128-CCM (RFC 3610) keyed by the site's
 * ft_secret over UDP port LWAC_FT_PEER_PORT. Never logs ft_secret or xxkey.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "lwac.h"

#define FT_HDR_LEN      18  /* "RFT1"(4) + ver(1) + nonce(13) */
#define FT_TAG_LEN       8
#define FT_VER           1
#define FT_MSG_KEY       1
#define FT_MSG_LEFT      2
#define FT_MSG_SYNC_REQ  3
#define FT_KEY_PT_LEN   81  /* type(1)+mac(6)+mdid(2)+akm(1)+ssid_len(1)+vlan(2)+ttl(4)+ssid(32)+xxkey(32) */
#define FT_LEFT_PT_LEN   7  /* type(1)+mac(6) */
#define FT_SYNC_PT_LEN   1  /* type(1) */
#define FT_MAX_TTL_S    43200u

static int ft_akm_shared(uint8_t akm)
{
    return akm == LWAC_AKM_FT_SAE || akm == LWAC_AKM_FT_DOT1X;
}

static int peer_allowed(const struct lwac_app *app, uint32_t ip_n)
{
    int i;
    for (i = 0; i < app->auth.ft_peer_count; i++)
        if (app->auth.ft_peers[i] == ip_n)
            return 1;
    return 0;
}

static void send_pkt_to(struct lwac_app *app, uint32_t dst_ip_n, const uint8_t *plain, size_t plen)
{
    uint8_t pkt[FT_HDR_LEN + FT_KEY_PT_LEN + FT_TAG_LEN];
    struct sockaddr_in dst;
    size_t total = FT_HDR_LEN + plen + FT_TAG_LEN;
    if (!app->auth.has_ft_secret || plen == 0 || plen > FT_KEY_PT_LEN)
        return;
    memcpy(pkt, "RFT1", 4);
    pkt[4] = FT_VER;
    lwac_rand(pkt + 5, 13);
    if (lwac_aes_ccm_encrypt(app->auth.ft_secret, pkt + 5, pkt, FT_HDR_LEN, plain, plen, pkt + FT_HDR_LEN, FT_TAG_LEN) != 0)
        return;
    if (app->test_ft_send) {
        app->test_ft_send(app->test_ctx, dst_ip_n, pkt, total);
        return;
    }
    if (app->ft_fd < 0)
        return;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = dst_ip_n;
    dst.sin_port = htons(LWAC_FT_PEER_PORT);
    (void)sendto(app->ft_fd, pkt, total, 0, (const struct sockaddr *)&dst, sizeof(dst));
}

static void send_all(struct lwac_app *app, const uint8_t *plain, size_t plen)
{
    int i;
    if (!app->auth.has_ft_secret || app->auth.ft_peer_count <= 0)
        return;
    for (i = 0; i < app->auth.ft_peer_count; i++)
        send_pkt_to(app, app->auth.ft_peers[i], plain, plen);
}

static void encode_key(const struct lwac_wlan_auth *w, const struct lwac_sta_entry *s, int64_t now_ms, uint8_t pt[FT_KEY_PT_LEN])
{
    int64_t rem = (s->ft_until_ms - now_ms + 999) / 1000;
    uint32_t ttl_s;
    if (rem <= 0)
        ttl_s = 0;
    else if ((uint64_t)rem > FT_MAX_TTL_S)
        ttl_s = FT_MAX_TTL_S;
    else
        ttl_s = (uint32_t)rem;
    memset(pt, 0, FT_KEY_PT_LEN);
    pt[0] = FT_MSG_KEY;
    memcpy(pt + 1, s->mac, 6);
    memcpy(pt + 7, w->mdid, 2);
    pt[9] = (uint8_t)s->ft_akm;
    pt[10] = w->ssid_len;
    lw_put_be16(pt + 11, s->vlan);
    lw_put_be32(pt + 13, ttl_s);
    memcpy(pt + 17, w->ssid, w->ssid_len > 32 ? 32 : w->ssid_len);
    memcpy(pt + 49, s->pmk, 32);
}

void lwac_ft_cache_put(struct lwac_app *app, const uint8_t mac[6], const uint8_t mdid[2],
                       uint8_t ft_akm, uint16_t vlan, const char *ssid, uint8_t ssid_len,
                       const uint8_t xxkey[32], int64_t until_ms)
{
    struct lwac_ft_cache *slot = NULL;
    int i;
    if (!ssid_len || ssid_len > 32 || !ft_akm_shared(ft_akm))
        return;
    for (i = 0; i < LWAC_MAX_STAS; i++) {
        struct lwac_ft_cache *c = &app->ft_cache[i];
        if (c->used && memcmp(c->mac, mac, 6) == 0 && c->ssid_len == ssid_len && memcmp(c->ssid, ssid, ssid_len) == 0) {
            slot = c;
            break;
        }
        if (!slot || (slot->used && (!c->used || c->until_ms < slot->until_ms)))
            slot = c;
    }
    if (!slot)
        return;
    memset(slot, 0, sizeof(*slot));
    slot->used = 1;
    memcpy(slot->mac, mac, 6);
    memcpy(slot->mdid, mdid, 2);
    slot->ft_akm = ft_akm;
    slot->vlan = vlan;
    slot->ssid_len = ssid_len;
    memcpy(slot->ssid, ssid, ssid_len);
    memcpy(slot->xxkey, xxkey, 32);
    slot->until_ms = until_ms;
}

const struct lwac_ft_cache *lwac_ft_cache_find(const struct lwac_app *app, const struct lwac_wlan_auth *w,
                                               const uint8_t mac[6], enum lwac_akm akm, int64_t now_ms)
{
    int i;
    if (!w || !w->has_mdid || !ft_akm_shared((uint8_t)akm))
        return NULL;
    for (i = 0; i < LWAC_MAX_STAS; i++) {
        const struct lwac_ft_cache *c = &app->ft_cache[i];
        if (!c->used || now_ms >= c->until_ms)
            continue;
        if (c->ft_akm == (uint8_t)akm &&
            memcmp(c->mac, mac, 6) == 0 &&
            memcmp(c->mdid, w->mdid, 2) == 0 &&
            c->ssid_len == w->ssid_len &&
            memcmp(c->ssid, w->ssid, w->ssid_len) == 0)
            return c;
    }
    return NULL;
}

void lwac_ft_cache_drop_mac(struct lwac_app *app, const uint8_t mac[6])
{
    int i;
    for (i = 0; i < LWAC_MAX_STAS; i++)
        if (app->ft_cache[i].used && memcmp(app->ft_cache[i].mac, mac, 6) == 0)
            memset(&app->ft_cache[i], 0, sizeof(app->ft_cache[i]));
}

void lwac_ft_cache_prune(struct lwac_app *app)
{
    int i, j;
    for (i = 0; i < LWAC_MAX_STAS; i++) {
        struct lwac_ft_cache *c = &app->ft_cache[i];
        int keep = 0;
        if (!c->used)
            continue;
        for (j = 0; j < LWAC_MAX_WLANS; j++) {
            const struct lwac_wlan_auth *w = &app->auth.wlans[j];
            if (w->used && w->has_mdid && w->ssid_len == c->ssid_len &&
                memcmp(w->ssid, c->ssid, c->ssid_len) == 0 &&
                memcmp(w->mdid, c->mdid, 2) == 0 &&
                lwac_auth_admits(&app->auth, w, c->mac)) {
                keep = 1;
                break;
            }
        }
        if (!keep)
            memset(c, 0, sizeof(*c));
    }
}

void lwac_ft_peer_push_key(struct lwac_app *app, const struct lwac_wlan_auth *w,
                           const struct lwac_sta_entry *s, int64_t now_ms)
{
    uint8_t pt[FT_KEY_PT_LEN];
    if (!app->auth.has_ft_secret || app->auth.ft_peer_count <= 0)
        return;
    if (!w || !w->has_mdid || !s || !ft_akm_shared((uint8_t)s->ft_akm) || s->ft_until_ms <= now_ms)
        return;
    encode_key(w, s, now_ms, pt);
    send_all(app, pt, sizeof(pt));
    memset(pt + 49, 0, 32);
}

void lwac_ft_peer_push_left(struct lwac_app *app, const uint8_t mac[6])
{
    uint8_t pt[FT_LEFT_PT_LEN];
    if (!app->auth.has_ft_secret || app->auth.ft_peer_count <= 0)
        return;
    pt[0] = FT_MSG_LEFT;
    memcpy(pt + 1, mac, 6);
    send_all(app, pt, sizeof(pt));
}

void lwac_ft_peer_request_sync(struct lwac_app *app)
{
    uint8_t pt[FT_SYNC_PT_LEN] = { FT_MSG_SYNC_REQ };
    send_all(app, pt, sizeof(pt));
}

int lwac_ft_peer_open(struct lwac_app *app)
{
    struct sockaddr_in bind_addr;
    int fd, yes = 1, flags;
    if (!app->auth.has_ft_secret)
        return 0;
    if (app->ft_fd >= 0) {
        memcpy(app->ft_bound_secret, app->auth.ft_secret, 16);
        app->ft_bound = 1;
        return 0;
    }
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        lwac_log(1, "ft_peer: socket failed: %s", strerror(errno));
        return -1;
    }
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    bind_addr.sin_port = htons(LWAC_FT_PEER_PORT);
    if (bind(fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
        lwac_log(1, "ft_peer: bind %u failed: %s", (unsigned)LWAC_FT_PEER_PORT, strerror(errno));
        close(fd);
        return -1;
    }
    app->ft_fd = fd;
    memcpy(app->ft_bound_secret, app->auth.ft_secret, 16);
    app->ft_bound = 1;
    lwac_log(2, "ft_peer: listening on udp/%u (%d peers)", (unsigned)LWAC_FT_PEER_PORT, app->auth.ft_peer_count);
    if (app->auth.ft_peer_count > 0)
        lwac_ft_peer_request_sync(app);
    return 0;
}

void lwac_ft_peer_close(struct lwac_app *app)
{
    if (app->ft_fd >= 0) {
        close(app->ft_fd);
        app->ft_fd = -1;
    }
    memset(app->ft_bound_secret, 0, sizeof(app->ft_bound_secret));
    app->ft_bound = 0;
}

void lwac_ft_peer_reload(struct lwac_app *app)
{
    int had_peers = app->ft_bound;
    if (!app->auth.has_ft_secret) {
        lwac_ft_peer_close(app);
        memset(app->ft_cache, 0, sizeof(app->ft_cache));
        return;
    }
    if (app->ft_bound && memcmp(app->ft_bound_secret, app->auth.ft_secret, 16) != 0)
        memset(app->ft_cache, 0, sizeof(app->ft_cache));
    else
        lwac_ft_cache_prune(app);
    if (app->ft_fd < 0)
        (void)lwac_ft_peer_open(app);
    else {
        memcpy(app->ft_bound_secret, app->auth.ft_secret, 16);
        app->ft_bound = 1;
        if (!had_peers && app->auth.ft_peer_count > 0)
            lwac_ft_peer_request_sync(app);
    }
}

void lwac_ft_peer_ingest(struct lwac_app *app, uint32_t src_ip_n, const uint8_t *pkt, size_t len, int64_t now_ms)
{
    uint8_t pt[FT_KEY_PT_LEN];
    size_t plen;
    if (!app->auth.has_ft_secret || !peer_allowed(app, src_ip_n))
        return;
    if (len < FT_HDR_LEN + 1 + FT_TAG_LEN || len > FT_HDR_LEN + FT_KEY_PT_LEN + FT_TAG_LEN)
        return;
    if (memcmp(pkt, "RFT1", 4) != 0 || pkt[4] != FT_VER)
        return;
    plen = len - FT_HDR_LEN - FT_TAG_LEN;
    if (lwac_aes_ccm_decrypt(app->auth.ft_secret, pkt + 5, pkt, FT_HDR_LEN,
                             pkt + FT_HDR_LEN, len - FT_HDR_LEN, pt, FT_TAG_LEN) != 0)
        return;

    if (pt[0] == FT_MSG_KEY && plen == FT_KEY_PT_LEN) {
        uint8_t mac[6], mdid[2], akm = pt[9], ssid_len = pt[10];
        uint16_t vlan = lw_be16(pt + 11);
        uint32_t ttl_s = lw_be32(pt + 13);
        char ssid[32];
        if (ssid_len == 0 || ssid_len > 32 || ttl_s == 0 || !ft_akm_shared(akm)) {
            memset(pt, 0, sizeof(pt));
            return;
        }
        if (ttl_s > FT_MAX_TTL_S)
            ttl_s = FT_MAX_TTL_S;
        memcpy(mac, pt + 1, 6);
        memcpy(mdid, pt + 7, 2);
        memcpy(ssid, pt + 17, ssid_len);
        lwac_ft_cache_put(app, mac, mdid, akm, vlan, ssid, ssid_len, pt + 49, now_ms + (int64_t)ttl_s * 1000LL);
        lwac_log(2, "ft_peer: received FT key akm=%u ttl=%us", (unsigned)akm, (unsigned)ttl_s);
    } else if (pt[0] == FT_MSG_LEFT && plen == FT_LEFT_PT_LEN) {
        lwac_sta_peer_left(app, pt + 1, now_ms);
    } else if (pt[0] == FT_MSG_SYNC_REQ && plen == FT_SYNC_PT_LEN) {
        int i;
        for (i = 0; i < LWAC_MAX_STAS; i++) {
            const struct lwac_sta_entry *s = &app->stas[i];
            const struct lwac_wlan_auth *w;
            uint8_t reply[FT_KEY_PT_LEN];
            if (s->state != LWAC_STA_JOINED || !ft_akm_shared((uint8_t)s->ft_akm) || s->ft_until_ms <= now_ms)
                continue;
            w = lwac_auth_find_id(&app->auth, s->radio, s->wlan_id);
            if (!w || !w->has_mdid)
                continue;
            encode_key(w, s, now_ms, reply);
            send_pkt_to(app, src_ip_n, reply, sizeof(reply));
            memset(reply + 49, 0, 32);
        }
    }
    memset(pt, 0, sizeof(pt));
}

void lwac_ft_peer_read(struct lwac_app *app)
{
    uint8_t buf[256];
    struct sockaddr_in src;
    socklen_t sl;
    ssize_t n;
    int64_t now = lwac_mono_ms();
    if (app->ft_fd < 0)
        return;
    for (;;) {
        sl = sizeof(src);
        n = recvfrom(app->ft_fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &sl);
        if (n <= 0)
            break;
        lwac_ft_peer_ingest(app, src.sin_addr.s_addr, buf, (size_t)n, now);
    }
}
