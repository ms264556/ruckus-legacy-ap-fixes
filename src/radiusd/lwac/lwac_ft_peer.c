// SPDX-License-Identifier: MIT
/*
 * lwac_ft_peer.c - Encrypted AP-to-AP 802.11r key sync and stale-client eviction (RFT1).
 *
 * Wire format:
 *   AAD / Header (18 B): "RFT1"(4) | ver=1(1) | nonce(13)
 *   nonce(13):           sender_mac(6) | boot_id(3) | seq_be32(4)   (deterministic, unique)
 *   Body:                AES-128-CCM encrypted plaintext + 16-byte (128-bit) auth tag
 *
 * Security properties:
 *   - 128-bit CCM tag, deterministic per-(AP, boot, seq) nonce (zero collision risk).
 *   - Reflection dropped (sender_mac == self).
 *   - Source IP checked against site's ft_peer allow-list.
 *   - Per-peer 64-packet sliding replay window updated only after CCM verification.
 *   - UTC wall_s freshness check (+/-60 s for LEFT/SYNC_REQ; exp_wall > now_wall for KEY).
 *   - Per-peer 5 s rate limit on SYNC_REQ.
 *   - Incoming FT_MSG_KEY checked against local lwac_auth_admits() before caching.
 *   - Volatile secure_zero() on all secret/plaintext buffers; never logs ft_secret or xxkey.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "lwac.h"

#define FT_HDR_LEN        18  /* "RFT1"(4) + ver(1) + nonce(13) */
#define FT_TAG_LEN        16  /* full 128-bit AES-128-CCM authentication tag */
#define FT_VER             1
#define FT_MSG_KEY         1
#define FT_MSG_LEFT        2
#define FT_MSG_SYNC_REQ    3
#define FT_MSG_PMKR1       4
#define FT_KEY_PT_LEN     85  /* type(1)+wall(4)+mac(6)+mdid(2)+akm(1)+ssid_len(1)+vlan(2)+ttl(4)+ssid(32)+xxkey(32) */
#define FT_PMKR1_PT_LEN  150  /* type(1)+wall(4)+mac(6)+mdid(2)+akm(1)+ssid_len(1)+vlan(2)+ttl(4)+ssid(32)+pmk_r1(32)+r1_name(16)+r0kh_len(1)+r0kh(48) */
#define FT_LEFT_PT_LEN    11  /* type(1)+wall(4)+mac(6) */
#define FT_SYNC_PT_LEN     5  /* type(1)+wall(4) */
#define FT_MAX_TTL_S   43200u
#define FT_MIN_WALL   1700000000u
#define FT_MAX_SKEW_S     60u
#define FT_SYNC_COOL_MS 5000LL

static void secure_zero(void *p, size_t n)
{
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (n--)
        *vp++ = 0;
}

static int ft_akm_shared(uint8_t akm)
{
    return akm == LWAC_AKM_FT_PSK || akm == LWAC_AKM_FT_SAE || akm == LWAC_AKM_FT_DOT1X;
}

static uint32_t current_wall_s(void)
{
    time_t t = time(NULL);
    if (t < (time_t)FT_MIN_WALL)
        return 0;
    return (uint32_t)t;
}

static void self_mac(const struct lwac_app *app, uint8_t out[6])
{
    static const uint8_t zero[6] = { 0 };
    if (memcmp(app->sb.ap_mac, zero, 6) != 0)
        memcpy(out, app->sb.ap_mac, 6);
    else if (app->auth.wlans[0].used)
        memcpy(out, app->auth.wlans[0].bssid, 6);
    else
        memset(out, 0, 6);
}

static int peer_allowed(const struct lwac_app *app, uint32_t ip_n)
{
    int i;
    for (i = 0; i < app->auth.ft_peer_count; i++)
        if (app->auth.ft_peers[i] == ip_n)
            return 1;
    return 0;
}

static struct lwac_ft_peer_state *peer_state_find(struct lwac_app *app, const uint8_t mac[6], int create)
{
    struct lwac_ft_peer_state *slot = NULL;
    int i;
    for (i = 0; i < LWAC_MAX_FT_PEERS; i++) {
        if (app->ft_seen[i].used && memcmp(app->ft_seen[i].mac, mac, 6) == 0)
            return &app->ft_seen[i];
        if (create && !slot && !app->ft_seen[i].used)
            slot = &app->ft_seen[i];
    }
    if (create && !slot)
        slot = &app->ft_seen[0];
    return slot;
}

static int replay_check(const struct lwac_ft_peer_state *st, const uint8_t boot_id[3], uint32_t seq)
{
    if (seq == 0)
        return -1;
    if (!st || !st->used || memcmp(st->boot_id, boot_id, 3) != 0)
        return 0; /* new peer or new boot_id; validated by CCM + freshness */
    if (seq > st->max_seq)
        return 0;
    if ((uint64_t)st->max_seq - (uint64_t)seq >= 64)
        return -1;
    if (st->win & (1ULL << (st->max_seq - seq)))
        return -1;
    return 0;
}

static void replay_accept(struct lwac_app *app, const uint8_t mac[6], const uint8_t boot_id[3], uint32_t seq)
{
    struct lwac_ft_peer_state *st = peer_state_find(app, mac, 1);
    if (!st)
        return;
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

static void send_pkt_to(struct lwac_app *app, uint32_t dst_ip_n, const uint8_t *plain, size_t plen)
{
    uint8_t pkt[FT_HDR_LEN + FT_PMKR1_PT_LEN + FT_TAG_LEN];
    uint8_t mac[6];
    struct sockaddr_in dst;
    size_t total = FT_HDR_LEN + plen + FT_TAG_LEN;
    if (!app->auth.has_ft_secret || plen == 0 || plen > FT_PMKR1_PT_LEN)
        return;
    if (app->ft_tx_seq == 0 && (app->ft_boot_id[0] | app->ft_boot_id[1] | app->ft_boot_id[2]) == 0)
        lwac_rand(app->ft_boot_id, 3);
    app->ft_tx_seq++;
    if (app->ft_tx_seq == 0) {
        lwac_rand(app->ft_boot_id, 3);
        app->ft_tx_seq = 1;
    }
    self_mac(app, mac);
    memcpy(pkt, "RFT1", 4);
    pkt[4] = FT_VER;
    memcpy(pkt + 5, mac, 6);
    memcpy(pkt + 11, app->ft_boot_id, 3);
    lw_put_be32(pkt + 14, app->ft_tx_seq);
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
    lw_put_be32(pt + 1, current_wall_s());
    memcpy(pt + 5, s->mac, 6);
    memcpy(pt + 11, w->mdid, 2);
    pt[13] = (uint8_t)s->ft_akm;
    pt[14] = w->ssid_len;
    lw_put_be16(pt + 15, s->vlan);
    lw_put_be32(pt + 17, ttl_s);
    memcpy(pt + 21, w->ssid, w->ssid_len > 32 ? 32 : w->ssid_len);
    memcpy(pt + 53, s->pmk, 32);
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
        if (c->used && !c->is_r1 && memcmp(c->mac, mac, 6) == 0 && c->ssid_len == ssid_len && memcmp(c->ssid, ssid, ssid_len) == 0) {
            slot = c;
            break;
        }
        if (!slot || (slot->used && (!c->used || c->until_ms < slot->until_ms)))
            slot = c;
    }
    if (!slot)
        return;
    secure_zero(slot, sizeof(*slot));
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

void lwac_ft_cache_put_r1(struct lwac_app *app, const uint8_t mac[6], const uint8_t mdid[2],
                          uint8_t ft_akm, uint16_t vlan, const char *ssid, uint8_t ssid_len,
                          const uint8_t pmk_r1[32], const uint8_t r1_name[16],
                          const uint8_t *r0kh, uint8_t r0kh_len, int64_t until_ms)
{
    struct lwac_ft_cache *slot = NULL;
    int i;
    if (!ssid_len || ssid_len > 32 || !r0kh_len || r0kh_len > 48 || (ft_akm != 0 && !ft_akm_shared(ft_akm)))
        return;
    for (i = 0; i < LWAC_MAX_STAS; i++) {
        struct lwac_ft_cache *c = &app->ft_cache[i];
        if (c->used && c->is_r1 && memcmp(c->mac, mac, 6) == 0 &&
            c->ssid_len == ssid_len && memcmp(c->ssid, ssid, ssid_len) == 0 &&
            c->r0kh_len == r0kh_len && memcmp(c->r0kh_id, r0kh, r0kh_len) == 0) {
            slot = c;
            break;
        }
        if (!slot || (slot->used && (!c->used || c->until_ms < slot->until_ms)))
            slot = c;
    }
    if (!slot)
        return;
    secure_zero(slot, sizeof(*slot));
    slot->used = 1;
    slot->is_r1 = 1;
    slot->r0kh_len = r0kh_len;
    memcpy(slot->mac, mac, 6);
    memcpy(slot->mdid, mdid, 2);
    slot->ft_akm = ft_akm;
    slot->vlan = vlan;
    slot->ssid_len = ssid_len;
    memcpy(slot->ssid, ssid, ssid_len);
    memcpy(slot->r0kh_id, r0kh, r0kh_len);
    memcpy(slot->r1_name, r1_name, 16);
    memcpy(slot->xxkey, pmk_r1, 32);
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
        if (!c->used || c->is_r1 || now_ms >= c->until_ms)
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

const struct lwac_ft_cache *lwac_ft_cache_find_r1(const struct lwac_app *app, const struct lwac_wlan_auth *w,
                                                  const uint8_t mac[6], enum lwac_akm akm,
                                                  const uint8_t *r0kh, uint8_t r0kh_len,
                                                  const uint8_t r1_name[16], int64_t now_ms)
{
    int i;
    if (!w || !w->has_mdid || !r0kh || !r0kh_len || r0kh_len > 48 || !ft_akm_shared((uint8_t)akm))
        return NULL;
    for (i = 0; i < LWAC_MAX_STAS; i++) {
        const struct lwac_ft_cache *c = &app->ft_cache[i];
        if (!c->used || !c->is_r1 || now_ms >= c->until_ms)
            continue;
        if ((c->ft_akm == 0 || c->ft_akm == (uint8_t)akm) &&
            c->r0kh_len == r0kh_len &&
            memcmp(c->r0kh_id, r0kh, r0kh_len) == 0 &&
            memcmp(c->r1_name, r1_name, 16) == 0 &&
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
            secure_zero(&app->ft_cache[i], sizeof(app->ft_cache[i]));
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
            secure_zero(c, sizeof(*c));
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
    secure_zero(pt, sizeof(pt));
}

void lwac_ft_peer_push_left(struct lwac_app *app, const uint8_t mac[6])
{
    uint8_t pt[FT_LEFT_PT_LEN];
    if (!app->auth.has_ft_secret || app->auth.ft_peer_count <= 0)
        return;
    pt[0] = FT_MSG_LEFT;
    lw_put_be32(pt + 1, current_wall_s());
    memcpy(pt + 5, mac, 6);
    send_all(app, pt, sizeof(pt));
}

void lwac_ft_peer_request_sync(struct lwac_app *app)
{
    uint8_t pt[FT_SYNC_PT_LEN];
    pt[0] = FT_MSG_SYNC_REQ;
    lw_put_be32(pt + 1, current_wall_s());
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
    lwac_rand(app->ft_boot_id, 3);
    app->ft_tx_seq = 0;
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
    secure_zero(app->ft_bound_secret, sizeof(app->ft_bound_secret));
    secure_zero(app->ft_seen, sizeof(app->ft_seen));
    app->ft_bound = 0;
}

void lwac_ft_peer_reload(struct lwac_app *app)
{
    int had_peers = app->ft_bound;
    if (!app->auth.has_ft_secret) {
        lwac_ft_peer_close(app);
        secure_zero(app->ft_cache, sizeof(app->ft_cache));
        return;
    }
    if (app->ft_bound && memcmp(app->ft_bound_secret, app->auth.ft_secret, 16) != 0) {
        secure_zero(app->ft_cache, sizeof(app->ft_cache));
        secure_zero(app->ft_seen, sizeof(app->ft_seen));
    } else {
        lwac_ft_cache_prune(app);
    }
    if (app->ft_fd < 0)
        (void)lwac_ft_peer_open(app);
    else {
        memcpy(app->ft_bound_secret, app->auth.ft_secret, 16);
        app->ft_bound = 1;
        if (!had_peers && app->auth.ft_peer_count > 0)
            lwac_ft_peer_request_sync(app);
    }
}

static int wall_within_skew(uint32_t msg_wall, uint32_t now_wall)
{
    if (msg_wall < FT_MIN_WALL || now_wall < FT_MIN_WALL)
        return 1; /* clock not yet synced */
    if (msg_wall > now_wall + FT_MAX_SKEW_S)
        return 0;
    if (now_wall > msg_wall + FT_MAX_SKEW_S)
        return 0;
    return 1;
}

void lwac_ft_peer_ingest(struct lwac_app *app, uint32_t src_ip_n, const uint8_t *pkt, size_t len, int64_t now_ms)
{
    uint8_t pt[FT_PMKR1_PT_LEN], my_mac[6], sender_mac[6], boot_id[3];
    struct lwac_ft_peer_state *st;
    uint32_t seq, msg_wall, now_wall;
    size_t plen;

    if (!app->auth.has_ft_secret || !peer_allowed(app, src_ip_n))
        return;
    if (len < FT_HDR_LEN + FT_SYNC_PT_LEN + FT_TAG_LEN || len > FT_HDR_LEN + FT_PMKR1_PT_LEN + FT_TAG_LEN)
        return;
    if (memcmp(pkt, "RFT1", 4) != 0 || pkt[4] != FT_VER)
        return;

    memcpy(sender_mac, pkt + 5, 6);
    memcpy(boot_id, pkt + 11, 3);
    seq = lw_be32(pkt + 14);
    self_mac(app, my_mac);
    if (memcmp(sender_mac, my_mac, 6) == 0)
        return; /* drop reflected packet */

    st = peer_state_find(app, sender_mac, 0);
    if (replay_check(st, boot_id, seq) != 0)
        return;

    plen = len - FT_HDR_LEN - FT_TAG_LEN;
    if (lwac_aes_ccm_decrypt(app->auth.ft_secret, pkt + 5, pkt, FT_HDR_LEN,
                             pkt + FT_HDR_LEN, len - FT_HDR_LEN, pt, FT_TAG_LEN) != 0)
        return;

    msg_wall = lw_be32(pt + 1);
    now_wall = current_wall_s();

    if (pt[0] == FT_MSG_KEY && plen == FT_KEY_PT_LEN) {
        uint8_t mac[6], mdid[2], akm = pt[13], ssid_len = pt[14];
        uint16_t vlan = lw_be16(pt + 15);
        uint32_t ttl_s = lw_be32(pt + 17);
        char ssid[32];
        int i, admitted = 0;

        if (ssid_len == 0 || ssid_len > 32 || ttl_s == 0 || ttl_s > FT_MAX_TTL_S || !ft_akm_shared(akm))
            goto out;
        if (msg_wall >= FT_MIN_WALL && now_wall >= FT_MIN_WALL) {
            uint64_t exp_wall = (uint64_t)msg_wall + (uint64_t)ttl_s;
            if (msg_wall > now_wall + FT_MAX_SKEW_S || exp_wall <= (uint64_t)now_wall)
                goto out;
            ttl_s = (uint32_t)(exp_wall - (uint64_t)now_wall);
            if (ttl_s > FT_MAX_TTL_S)
                ttl_s = FT_MAX_TTL_S;
        }
        memcpy(mac, pt + 5, 6);
        memcpy(mdid, pt + 11, 2);
        memcpy(ssid, pt + 21, ssid_len);
        for (i = 0; i < LWAC_MAX_WLANS; i++) {
            const struct lwac_wlan_auth *w = &app->auth.wlans[i];
            if (w->used && w->has_mdid && w->ssid_len == ssid_len &&
                memcmp(w->ssid, ssid, ssid_len) == 0 && memcmp(w->mdid, mdid, 2) == 0 &&
                lwac_auth_admits(&app->auth, w, mac)) {
                admitted = 1;
                break;
            }
        }
        if (!admitted)
            goto out;
        replay_accept(app, sender_mac, boot_id, seq);
        lwac_ft_cache_put(app, mac, mdid, akm, vlan, ssid, ssid_len, pt + 53, now_ms + (int64_t)ttl_s * 1000LL);
        lwac_log(2, "ft_peer: received FT key akm=%u ttl=%us", (unsigned)akm, (unsigned)ttl_s);
    } else if (pt[0] == FT_MSG_PMKR1 && plen == FT_PMKR1_PT_LEN) {
        uint8_t mac[6], mdid[2], akm = pt[13], ssid_len = pt[14], r0kh_len = pt[101];
        uint16_t vlan = lw_be16(pt + 15);
        uint32_t ttl_s = lw_be32(pt + 17);
        char ssid[32];
        int i, admitted = 0;

        if (ssid_len == 0 || ssid_len > 32 || r0kh_len == 0 || r0kh_len > 48 ||
            ttl_s == 0 || ttl_s > FT_MAX_TTL_S || (akm != 0 && !ft_akm_shared(akm)))
            goto out;
        if (msg_wall >= FT_MIN_WALL && now_wall >= FT_MIN_WALL) {
            uint64_t exp_wall = (uint64_t)msg_wall + (uint64_t)ttl_s;
            if (msg_wall > now_wall + FT_MAX_SKEW_S || exp_wall <= (uint64_t)now_wall)
                goto out;
            ttl_s = (uint32_t)(exp_wall - (uint64_t)now_wall);
            if (ttl_s > FT_MAX_TTL_S)
                ttl_s = FT_MAX_TTL_S;
        }
        memcpy(mac, pt + 5, 6);
        memcpy(mdid, pt + 11, 2);
        memcpy(ssid, pt + 21, ssid_len);
        for (i = 0; i < LWAC_MAX_WLANS; i++) {
            const struct lwac_wlan_auth *w = &app->auth.wlans[i];
            if (w->used && w->has_mdid && w->ssid_len == ssid_len &&
                memcmp(w->ssid, ssid, ssid_len) == 0 && memcmp(w->mdid, mdid, 2) == 0 &&
                lwac_auth_admits(&app->auth, w, mac)) {
                admitted = 1;
                break;
            }
        }
        if (!admitted)
            goto out;
        replay_accept(app, sender_mac, boot_id, seq);
        lwac_ft_cache_put_r1(app, mac, mdid, akm, vlan, ssid, ssid_len,
                             pt + 53, pt + 85, pt + 102, r0kh_len,
                             now_ms + (int64_t)ttl_s * 1000LL);
        lwac_log(2, "ft_peer: received FT PMK-R1 r0kh_len=%u ttl=%us", (unsigned)r0kh_len, (unsigned)ttl_s);
    } else if (pt[0] == FT_MSG_LEFT && plen == FT_LEFT_PT_LEN) {
        if (!wall_within_skew(msg_wall, now_wall))
            goto out;
        replay_accept(app, sender_mac, boot_id, seq);
        lwac_sta_peer_left(app, pt + 5, now_ms);
    } else if (pt[0] == FT_MSG_SYNC_REQ && plen == FT_SYNC_PT_LEN) {
        int i;
        if (!wall_within_skew(msg_wall, now_wall))
            goto out;
        replay_accept(app, sender_mac, boot_id, seq);
        st = peer_state_find(app, sender_mac, 0);
        if (st && st->last_sync_ms && now_ms < st->last_sync_ms + FT_SYNC_COOL_MS)
            goto out;
        if (st)
            st->last_sync_ms = now_ms;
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
            secure_zero(reply, sizeof(reply));
        }
    }

out:
    secure_zero(pt, sizeof(pt));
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
