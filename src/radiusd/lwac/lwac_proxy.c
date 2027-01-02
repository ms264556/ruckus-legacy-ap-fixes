// SPDX-License-Identifier: MIT
/*
 * lwac_proxy.c - Northbound LWAPP client (lwac <-> RuckusMiniController).
 * Replays captured apmgr Discovery/Join/Configure Request, caches exact 0x0b/0x25 blobs,
 * suppresses identical pushes on reconnect (zero 30s BSS rebuild), and seamlessly fails over
 * to local offline auth when upstream misses Echoes — never disturbing southbound RUN.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "lwac.h"

#define NB_ECHO_INTERVAL_MS  15000
#define NB_ECHO_TRIES        4
#define NB_PROBE_MS          2000    /* between echoes while something waits for a controller that is silent */
#define NB_KA_INTERVAL_MS    25000
#define LWAC_PMTU_RETRY_MS   250
#define LWAC_PMTU_MAX_TRIES  2
#define LWAC_PMTU_VERIFY_MS  60000
#define LWAC_PMTU_RAISE_MS   300000
#define SB_GONE_MS           45000

static int nb_send_ctrl(struct lwac_app *app, const uint8_t *buf, size_t len)
{
    if (app->test_nb_send)
        return app->test_nb_send(app->test_ctx, 0, buf, len);
    if (app->nb.fd_ctrl < 0)
        return -1;
    return sendto(app->nb.fd_ctrl, buf, len, 0, (struct sockaddr *)&app->nb.up_ctrl, sizeof(app->nb.up_ctrl)) == (ssize_t)len ? 0 : -1;
}

static int nb_send_data_df(struct lwac_app *app, const uint8_t *buf, size_t len, int df)
{
    ssize_t n;
    int err;
    if (app->test_nb_send)
        return app->test_nb_send(app->test_ctx, 1, buf, len);
    if (app->nb.fd_data < 0)
        return -1;
#ifdef IP_MTU_DISCOVER
    if (df) {
        int v = IP_PMTUDISC_DO;
        (void)setsockopt(app->nb.fd_data, IPPROTO_IP, IP_MTU_DISCOVER, &v, sizeof(v));
    }
#else
    (void)df;
#endif
    n = sendto(app->nb.fd_data, buf, len, 0, (struct sockaddr *)&app->nb.up_data, sizeof(app->nb.up_data));
    err = errno;
#ifdef IP_MTU_DISCOVER
    if (df) {
        int v = IP_PMTUDISC_DONT;
        (void)setsockopt(app->nb.fd_data, IPPROTO_IP, IP_MTU_DISCOVER, &v, sizeof(v));
    }
#endif
    if (n == (ssize_t)len)
        return 0;
    if (n < 0 && err == EMSGSIZE)
        return -2;
    return -1;
}

static int nb_send_data(struct lwac_app *app, const uint8_t *buf, size_t len)
{
    int rc = nb_send_data_df(app, buf, len, 0);
    if (rc == -2 && app->nb.online && app->nb.pmtu_state == 0) {
        app->nb.path_mtu = (app->nb.path_mtu > LWAC_PMTU_BASE) ? LWAC_PMTU_BASE : LWAC_PMTU_MIN;
        lwac_nb_pmtu_start(app, lwac_mono_ms());
    }
    return rc;
}

static int sb_send_data(struct lwac_app *app, const uint8_t *buf, size_t len)
{
    if (app->test_sb_send)
        return app->test_sb_send(app->test_ctx, 1, buf, len);
    return lwac_transport_send(&app->tr, 1, buf, len);
}

int lwac_nb_open(struct lwac_nb *nb, const char *upstream_ip)
{
    memset(nb, 0, sizeof(*nb));
    nb->fd_ctrl = -1;
    nb->fd_data = -1;
    if (!upstream_ip || !*upstream_ip)
        return 0;
    nb->fd_ctrl = socket(AF_INET, SOCK_DGRAM, 0);
    nb->fd_data = socket(AF_INET, SOCK_DGRAM, 0);
    if (nb->fd_ctrl < 0 || nb->fd_data < 0) {
        lwac_nb_close(nb);
        return -1;
    }
    (void)fcntl(nb->fd_data, F_SETFL, O_NONBLOCK);
    nb->up_ctrl.sin_family = AF_INET;
    nb->up_ctrl.sin_port = htons(LWAC_CTRL_PORT);
    nb->up_data.sin_family = AF_INET;
    nb->up_data.sin_port = htons(LWAC_DATA_PORT);
    if (inet_pton(AF_INET, upstream_ip, &nb->up_ctrl.sin_addr) != 1 ||
        inet_pton(AF_INET, upstream_ip, &nb->up_data.sin_addr) != 1) {
        lwac_nb_close(nb);
        return -1;
    }
    nb->enabled = 1;
    nb->path_mtu = LWAC_PMTU_MAX;
    nb->backoff_ms = 2000;
    return 0;
}

void lwac_nb_close(struct lwac_nb *nb)
{
    lwac_reasm_reset(&nb->reasm);
    if (nb->fd_ctrl >= 0) { close(nb->fd_ctrl); nb->fd_ctrl = -1; }
    if (nb->fd_data >= 0) { close(nb->fd_data); nb->fd_data = -1; }
    nb->enabled = 0;
    nb->online = 0;
}

void lwac_nb_reset(struct lwac_nb *nb)
{
    lwac_reasm_reset(&nb->reasm);
    nb->state = LWAC_ST_IDLE;
    nb->keyed = 0;
    nb->online = 0;
    nb->tun_enc = 0;
    nb->path_mtu = LWAC_PMTU_MAX;
    nb->pmtu_lo = 0;
    nb->pmtu_hi = 0;
    nb->pmtu_cur = 0;
    nb->pmtu_state = 0;
    nb->pmtu_tries = 0;
    nb->pmtu_next_ms = 0;
    nb->pmtu_raise_ms = 0;
    nb->up_f1_len = 0;
    nb->up_f1_fid = 0;
    nb->last_ka_sent_ms = 0;
    nb->missed_echo = 0;
    nb->probing = nb->plan_came = 0;
}

/* The program's sockets take what anyone sends to their port. Not connected instead: the AP may get its address only later */
int lwac_nb_is_from(struct lwac_nb *nb, const struct sockaddr_in *want, const struct sockaddr_in *from)
{
    if (from->sin_addr.s_addr == want->sin_addr.s_addr && from->sin_port == want->sin_port)
        return 1;
    if (!nb->told_other) {
        const uint8_t *a = (const uint8_t *)&from->sin_addr.s_addr;
        nb->told_other = 1;
        lwac_log(1, "not from the controller's address, ignored: %u.%u.%u.%u port %u", a[0], a[1], a[2], a[3], ntohs(from->sin_port));
    }
    return 0;
}

/* For the controller to take the AP over and send what changed; to an AP on a mesh uplink it repeats a message for long */
#define OWED_WAIT_MS 120000

static void ask_plan(struct lwac_app *app)
{
    static const uint8_t plan[3] = { LWAC_EL_PLAN, 0, 0 };
    lwac_nb_send_encrypted(app, LWAC_MSG_STORED, app->nb.seq++, plan, sizeof(plan));
}

void lwac_nb_kick(struct lwac_nb *nb)
{
    if (!nb->enabled || nb->online || nb->state != LWAC_ST_IDLE)
        return;
    nb->backoff_ms = 2000;
    nb->next_action_ms = lwac_mono_ms();
}

static int nb_send_one_frag(struct lwac_app *app, uint8_t msg_type, uint8_t seq,
                            const uint8_t *blk, size_t blk_len)
{
    uint8_t dgram[2048], aad[8];
    size_t enc_len = blk_len + LWAC_CCM_TAG_LEN;
    size_t total = LWAC_CTRL_HDR_LEN + enc_len;
    if (total > sizeof(dgram) || !app->nb.keyed)
        return -1;
    dgram[0] = LWAPP_CTRL_FLAGS;
    dgram[1] = 0;
    lw_put_be16(dgram + 2, (uint16_t)(total - 6));
    dgram[4] = 0; dgram[5] = 0;
    dgram[6] = msg_type;
    dgram[7] = seq;
    lw_put_be16(dgram + 8, (uint16_t)enc_len);
    memcpy(dgram + 10, app->nb.sid, 4);
    memcpy(aad, dgram + 6, 8);
    lw_put_be16(aad + 2, (uint16_t)blk_len);
    if (lwac_aes_ccm_encrypt(app->nb.keys.mic_key, app->nb.keys.ccm_nonce,
                             aad, 8, blk, blk_len, dgram + LWAC_CTRL_HDR_LEN,
                             LWAC_CCM_TAG_LEN) != 0)
        return -1;
    return nb_send_ctrl(app, dgram, total);
}

int lwac_nb_send_encrypted(struct lwac_app *app, uint8_t msg_type, uint8_t seq,
                           const uint8_t *payload, size_t payload_len)
{
    size_t cnt = payload_len == 0 ? 1 : (payload_len + LWAC_FRAG_CHUNK - 1) / LWAC_FRAG_CHUNK;
    size_t i;
    if (cnt > 255)
        return -1;
    for (i = 0; i < cnt; i++) {
        uint8_t blk[LWAC_FRAG_HDR_LEN + LWAC_FRAG_CHUNK];
        size_t off = i * LWAC_FRAG_CHUNK;
        size_t flen = payload_len > off ? payload_len - off : 0;
        if (flen > LWAC_FRAG_CHUNK) flen = LWAC_FRAG_CHUNK;
        blk[0] = LWAPP_EL_CFG_FRAG;
        lw_put_be16(blk + 1, 8);
        lw_put_be16(blk + 3, LWAC_FRAG_CHUNK);
        lw_put_be16(blk + 5, (uint16_t)flen);
        blk[7] = (uint8_t)i;
        blk[8] = (uint8_t)cnt;
        lw_put_le16(blk + 9, (uint16_t)(i == cnt - 1 ? 1 : 0));
        if (flen) memcpy(blk + LWAC_FRAG_HDR_LEN, payload + off, flen);
        if (nb_send_one_frag(app, msg_type, seq, blk, LWAC_FRAG_HDR_LEN + flen) != 0)
            return -1;
    }
    return 0;
}

/* ---- Northbound WLAN / Config diff reconciliation ---- */

static int extract_wlan_id_from_0x25(const uint8_t *payload, size_t len,
                                     uint8_t *radio, uint16_t *wid, int *is_del)
{
    size_t p = 0;
    while (p + 3 <= len) {
        uint8_t t = payload[p];
        uint16_t l = lw_be16(payload + p + 1);
        if (p + 3 + l > len) break;
        if (t == LWAPP_EL_ADD_WLAN && l >= 5) {
            *radio = payload[p + 3];
            *wid = lw_be16(payload + p + 6); /* after radio(1) + capability(2) */
            *is_del = 0;
            return 0;
        }
        if (t == LWAPP_EL_DEL_WLAN && l >= 3) {
            *radio = payload[p + 3];
            *wid = lw_be16(payload + p + 4);
            *is_del = 1;
            return 0;
        }
        if (t == LWAPP_EL_UPD_WLAN && l >= 3) {
            *radio = payload[p + 3];
            *wid = lw_be16(payload + p + 4);
            *is_del = 2; /* update */
            return 0;
        }
        p += 3 + l;
    }
    return -1;
}

static int applied_wlan_matches(const struct lwac_sb *sb, uint8_t radio, uint16_t wid,
                                const uint8_t *payload, size_t len)
{
    uint8_t h[32];
    int i;
    lwac_sha256(payload, len, h);
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        if (sb->applied_wlan_valid[i] &&
            sb->applied_wlan_radio[i] == radio &&
            sb->applied_wlan_id[i] == wid &&
            memcmp(sb->applied_wlan_hash[i], h, 32) == 0)
            return 1;
    }
    return 0;
}

void lwac_sb_forget_applied_wlan(struct lwac_sb *sb, uint8_t radio, uint16_t wid)
{
    int i;
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        if (sb->applied_wlan_valid[i] &&
            sb->applied_wlan_radio[i] == radio &&
            sb->applied_wlan_id[i] == wid)
            sb->applied_wlan_valid[i] = 0;
    }
}

static void handle_nb_wlan_req(struct lwac_app *app, uint8_t seq, const uint8_t *full, size_t full_len)
{
    uint8_t radio = 0;
    uint16_t wid = 0;
    int kind = 0, changed = 1, gtk_only = 0;
    if (lwac_cache_note_vlan_keys(&app->cache, LWAPP_MSG_WLAN_REQ, full, full_len))
        lwac_cache_save(&app->cache, app->cache_path);
    if (extract_wlan_id_from_0x25(full, full_len, &radio, &wid, &kind) == 0) {
        if (kind == 1) { /* Delete WLAN */
            lwac_cache_remove_wlan(&app->cache, radio, wid);
            lwac_sb_forget_applied_wlan(&app->sb, radio, wid);
            lwac_sta_network_gone(app, radio, wid);
            lwac_cache_save(&app->cache, app->cache_path);
            lwac_sb_send_encrypted(app, LWAPP_MSG_WLAN_REQ, seq, full, full_len);
            return;
        }
        if (kind == 0) { /* Add WLAN */
            /* A plan that is behind the controller would keep this network off the air */
            if (lwac_cache_planned(&app->cache, radio, wid, full, full_len) != LWAC_PLANNED) {
                memset(&app->cache.plan, 0, sizeof(app->cache.plan));
                lwac_cache_save(&app->cache, app->cache_path);
            }
            lwac_cache_upsert_wlan(&app->cache, radio, wid, full, full_len, &changed, &gtk_only);
            lwac_sync_wlan_keys(app, radio, wid, full, full_len);
            if (changed)
                lwac_cache_save(&app->cache, app->cache_path);
            if (app->sb.state == LWAC_ST_RUN &&
                applied_wlan_matches(&app->sb, radio, wid, full, full_len)) {
                /* Identical WLAN already confirmed by apmgr: ack upstream without 30s rebuild */
                static const uint8_t rc0[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, 0 };
                lwac_nb_send_encrypted(app, LWAPP_MSG_WLAN_RSP, seq, rc0, sizeof(rc0));
                lwac_log(2, "suppressed identical Add WLAN radio=%u id=%u", radio, wid);
                return;
            }
            /* Only mark applied once southbound replies 0x26 Result=0 */
            app->sb.pend_wlan_valid = 1;
            app->sb.pend_wlan_seq = seq;
            app->sb.pend_wlan_radio = radio;
            app->sb.pend_wlan_id = wid;
            lwac_hash_wlan(full, full_len, app->sb.pend_wlan_hash, app->sb.pend_wlan_plain);
        } else if (kind == 2) { /* Update WLAN (GTK/IGTK rotation) */
            lwac_sync_wlan_keys(app, radio, wid, full, full_len);
            if (lwac_cache_update_wlan_key(&app->cache, radio, wid, full, full_len, &changed) == 0 && changed)
                lwac_cache_save(&app->cache, app->cache_path);
        }
    }
    if (app->sb.state == LWAC_ST_RUN)
        lwac_sb_send_encrypted(app, LWAPP_MSG_WLAN_REQ, seq, full, full_len);
}

/* The message that takes radios off the air has the AP's whole settings: with the radios on it ends the set-up */
static void keep_off_update(struct lwac_sb *sb, const uint8_t *full, size_t len)
{
    if (sb->radios_off && !sb->off_upd && (sb->off_upd = malloc(len))) {
        memcpy(sb->off_upd, full, len);
        sb->off_upd_len = len;
    } else if (!sb->radios_off) {
        free(sb->off_upd);
        sb->off_upd = NULL;
    }
}

static int lwapp_data_enc_offset(const uint8_t *dg, size_t total, uint16_t status, size_t *off_out)
{
    uint8_t ds;
    size_t hdrlen;
    if (dg[0] & 0x01) {
        *off_out = LWAC_DATA_HDR_LEN;
        return 0;
    }
    if (total < LWAC_DATA_HDR_LEN + 24 || (dg[6] & 0x0c) != 0x08)
        return -1;
    ds = (uint8_t)(dg[7] & 3);
    hdrlen = (ds == 3) ? 30 : 24;
    if ((dg[6] & 0xf0) == 0x80)
        hdrlen += 4;
    if ((status & 0x4000) && total >= 32 && (lw_be16(dg + 30) & 7))
        hdrlen += 4;
    if (LWAC_DATA_HDR_LEN + hdrlen >= total)
        return -1;
    *off_out = LWAC_DATA_HDR_LEN + hdrlen;
    return 0;
}

static size_t lwapp_pad_len(const uint8_t *plain, size_t plain_len)
{
    size_t rem = plain_len & 15;
    if (rem != 0)
        return 16 - rem;
    if (plain_len == 0)
        return 0;
    return memchr(plain + plain_len - 16, 0x80, 16) ? 16 : 0;
}

void lwac_nb_send_data_keepalive(struct lwac_app *app, int64_t now_ms)
{
    uint8_t ka[12];
    if (!app->nb.enabled || !app->nb.online)
        return;
    ka[0] = 0x30;
    ka[1] = 0x00;
    ka[2] = 0x00;
    ka[3] = 0x06;
    ka[4] = 0x00;
    ka[5] = 0x00;
    memcpy(ka + 6, app->nb.ap_mac, 6);
    if (nb_send_data(app, ka, sizeof(ka)) == 0)
        app->nb.last_ka_sent_ms = now_ms;
}

static size_t nb_max_udp_payload(const struct lwac_nb *nb)
{
    uint16_t mtu = (nb->path_mtu >= LWAC_PMTU_MIN && nb->path_mtu <= LWAC_PMTU_MAX)
        ? nb->path_mtu : LWAC_PMTU_MAX;
    return (size_t)(mtu - 28);
}

static int nb_pmtu_send(struct lwac_app *app, uint16_t probe_mtu, int64_t now_ms)
{
    struct lwac_nb *nb = &app->nb;
    uint8_t buf[LWAC_PMTU_MAX];
    size_t ulen = probe_mtu ? (size_t)(probe_mtu - 28) : 16;
    uint16_t confirmed = probe_mtu ? (nb->pmtu_lo ? nb->path_mtu : 0) : nb->path_mtu;
    if (ulen > sizeof(buf))
        ulen = sizeof(buf);
    memset(buf, 0, ulen);
    buf[0] = 0x30;
    buf[1] = 0x00;
    lw_put_be16(buf + 2, (uint16_t)(ulen - 6));
    lw_put_be16(buf + 4, LWAC_DATA_PMTU_PROBE);
    memcpy(buf + 6, nb->ap_mac, 6);
    lw_put_be16(buf + 12, ++nb->pmtu_seq);
    lw_put_be16(buf + 14, confirmed);
    nb->pmtu_sent_ms = now_ms;
    return nb_send_data_df(app, buf, ulen, probe_mtu > 0);
}

static void nb_pmtu_converge(struct lwac_app *app, uint16_t mtu, int64_t now_ms)
{
    struct lwac_nb *nb = &app->nb;
    nb->path_mtu = mtu;
    nb->pmtu_state = 0;
    nb->pmtu_cur = 0;
    nb->pmtu_tries = 0;
    nb->pmtu_next_ms = now_ms + LWAC_PMTU_VERIFY_MS;
    nb->pmtu_raise_ms = now_ms + LWAC_PMTU_RAISE_MS;
    lwac_log(2, "tunnel path MTU converged: %u B", (unsigned)mtu);
    (void)nb_pmtu_send(app, 0, now_ms);
}

static int nb_pmtu_advance_fail(struct lwac_app *app, int64_t now_ms)
{
    struct lwac_nb *nb = &app->nb;
    if (nb->pmtu_state == 2) {
        nb->pmtu_state = 1;
        nb->pmtu_lo = 0;
        nb->pmtu_hi = (nb->path_mtu > LWAC_PMTU_MIN + LWAC_PMTU_STEP)
            ? (uint16_t)(nb->path_mtu - LWAC_PMTU_STEP) : LWAC_PMTU_MIN;
        nb->pmtu_cur = (nb->pmtu_hi > LWAC_PMTU_BASE) ? LWAC_PMTU_BASE : LWAC_PMTU_MIN;
        nb->pmtu_tries = 0;
        return 1;
    }
    nb->pmtu_hi = (nb->pmtu_cur > LWAC_PMTU_MIN) ? (uint16_t)(nb->pmtu_cur - 1) : LWAC_PMTU_MIN;
    if (nb->pmtu_lo == 0) {
        if (nb->pmtu_cur > LWAC_PMTU_BASE) {
            nb->pmtu_cur = LWAC_PMTU_BASE;
            nb->pmtu_tries = 0;
            return 1;
        }
        if (nb->pmtu_cur > LWAC_PMTU_MIN) {
            nb->pmtu_cur = LWAC_PMTU_MIN;
            nb->pmtu_tries = 0;
            return 1;
        }
        /* No echo even at LWAC_PMTU_MIN: older controller without PMTU echo. */
        nb->pmtu_state = 0;
        nb->pmtu_cur = 0;
        nb->pmtu_tries = 0;
        nb->path_mtu = LWAC_PMTU_MAX;
        nb->pmtu_next_ms = 0;
        return 0;
    }
    if (nb->pmtu_hi <= nb->pmtu_lo || (nb->pmtu_hi - nb->pmtu_lo) < LWAC_PMTU_STEP) {
        nb_pmtu_converge(app, nb->pmtu_lo, now_ms);
        return 0;
    }
    {
        uint16_t mid = (uint16_t)(((nb->pmtu_lo + nb->pmtu_hi) / 2) & ~7u);
        if (mid <= nb->pmtu_lo) {
            nb_pmtu_converge(app, nb->pmtu_lo, now_ms);
            return 0;
        }
        nb->pmtu_cur = mid;
        nb->pmtu_tries = 0;
        return 1;
    }
}

static void nb_pmtu_send_cur(struct lwac_app *app, int64_t now_ms)
{
    struct lwac_nb *nb = &app->nb;
    int iter;
    for (iter = 0; iter < 8 && nb->pmtu_state != 0; iter++) {
        int rc = nb_pmtu_send(app, nb->pmtu_cur, now_ms);
        nb->pmtu_tries++;
        if (rc != -2)
            return;
        if (!nb_pmtu_advance_fail(app, now_ms))
            return;
    }
}

void lwac_nb_pmtu_start(struct lwac_app *app, int64_t now_ms)
{
    struct lwac_nb *nb = &app->nb;
    if (!nb->enabled || !nb->online)
        return;
    nb->pmtu_state = 1;
    nb->pmtu_lo = 0;
    nb->pmtu_hi = LWAC_PMTU_MAX;
    nb->pmtu_cur = LWAC_PMTU_MAX;
    nb->pmtu_tries = 0;
    nb_pmtu_send_cur(app, now_ms);
}

static void nb_pmtu_tick(struct lwac_app *app, int64_t now_ms)
{
    struct lwac_nb *nb = &app->nb;
    if (!nb->enabled || !nb->online)
        return;
    if (nb->pmtu_state != 0) {
        if (now_ms - nb->pmtu_sent_ms >= LWAC_PMTU_RETRY_MS) {
            if (nb->pmtu_tries < LWAC_PMTU_MAX_TRIES) {
                nb_pmtu_send_cur(app, now_ms);
            } else if (nb_pmtu_advance_fail(app, now_ms)) {
                nb_pmtu_send_cur(app, now_ms);
            }
        }
        return;
    }
    if (nb->pmtu_next_ms > 0 && now_ms >= nb->pmtu_next_ms) {
        if (nb->path_mtu < LWAC_PMTU_MAX && now_ms >= nb->pmtu_raise_ms) {
            lwac_nb_pmtu_start(app, now_ms);
        } else {
            nb->pmtu_state = 2;
            nb->pmtu_cur = nb->path_mtu;
            nb->pmtu_tries = 0;
            nb_pmtu_send_cur(app, now_ms);
        }
    }
}

static int nb_emit_data(struct lwac_app *app, uint8_t flag, uint8_t frag_id, uint16_t status,
                        const uint8_t *hdr, size_t hdr_len, const uint8_t *plain, size_t plain_len,
                        int encrypt)
{
    uint8_t out[2048];
    size_t enc_off = LWAC_DATA_HDR_LEN + hdr_len;
    size_t pad = encrypt ? lwapp_pad_len(plain, plain_len) : 0;
    size_t pay_len = plain_len + pad;
    if (enc_off + pay_len > sizeof(out))
        return -1;
    if (encrypt && pay_len == 0)
        return -1;
    out[0] = flag;
    out[1] = frag_id;
    lw_put_be16(out + 2, (uint16_t)(hdr_len + pay_len));
    lw_put_be16(out + 4, (uint16_t)(encrypt ? (status | 0x1000u) : (status & ~0x1000u)));
    if (hdr_len)
        memcpy(out + LWAC_DATA_HDR_LEN, hdr, hdr_len);
    if (plain_len)
        memcpy(out + enc_off, plain, plain_len);
    if (encrypt) {
        if (pad) {
            out[enc_off + plain_len] = 0x80;
            if (pad > 1)
                memset(out + enc_off + plain_len + 1, 0, pad - 1);
        }
        if (lwac_aes_cbc_encrypt(app->nb.keys.mic_key, app->nb.keys.data_iv,
                                 out + enc_off, pay_len, out + enc_off) != 0)
            return -1;
    }
    return nb_send_data(app, out, enc_off + pay_len);
}

static void nb_relay_unfrag_up(struct lwac_app *app, uint8_t flag, uint16_t status,
                               const uint8_t *hdr, size_t hdr_len,
                               const uint8_t *plain, size_t plain_len, size_t max_udp)
{
    struct lwac_nb *nb = &app->nb;
    size_t enc_off = LWAC_DATA_HDR_LEN + hdr_len;
    size_t pad = nb->tun_enc ? lwapp_pad_len(plain, plain_len) : 0;
    if (enc_off + plain_len + pad > max_udp && plain_len >= 32) {
        size_t overhead = enc_off + (nb->tun_enc ? 16 : 0);
        size_t split = (max_udp > overhead + 16) ? ((max_udp - overhead) & ~(size_t)15) : 512;
        uint8_t fid;
        if (split > 1024) split = 1024;
        if (split >= plain_len) split = (plain_len / 2) & ~(size_t)15;
        if (split < 16) split = 16;
        fid = ++nb->data_frag_id;
        if (!fid) fid = ++nb->data_frag_id;
        (void)nb_emit_data(app, (uint8_t)(flag | 0x02), fid, status, hdr, hdr_len, plain, split, nb->tun_enc);
        (void)nb_emit_data(app, (uint8_t)(flag | 0x01), fid, status, NULL, 0, plain + split, plain_len - split, nb->tun_enc);
        return;
    }
    (void)nb_emit_data(app, flag, 0, status, hdr, hdr_len, plain, plain_len, nb->tun_enc);
}

void lwac_nb_relay_data_up(struct lwac_app *app, const uint8_t *dg, size_t len)
{
    struct lwac_nb *nb = &app->nb;
    uint16_t lw_len, status;
    size_t total, enc_off, plain_len, pad, max_udp;
    if (!nb->online || !nb->keyed || len < LWAC_DATA_HDR_LEN)
        return;
    lw_len = lw_be16(dg + 2);
    total = LWAC_DATA_HDR_LEN + (size_t)lw_len;
    if (total > len || total > 2048)
        return;
    status = lw_be16(dg + 4);
    max_udp = nb_max_udp_payload(nb);

    if ((dg[0] & 0x03) == 0) {
        if (lwapp_data_enc_offset(dg, total, status, &enc_off) != 0)
            return;
        nb_relay_unfrag_up(app, dg[0], status,
                           dg + LWAC_DATA_HDR_LEN, enc_off - LWAC_DATA_HDR_LEN,
                           dg + enc_off, total - enc_off, max_udp);
        return;
    }
    if ((dg[0] & 0x02) != 0) {
        if (lwapp_data_enc_offset(dg, total, status, &enc_off) != 0)
            return;
        plain_len = total - enc_off;
        pad = nb->tun_enc ? lwapp_pad_len(dg + enc_off, plain_len) : 0;
        if (enc_off + plain_len + pad > max_udp && total <= sizeof(nb->up_f1)) {
            memcpy(nb->up_f1, dg, total);
            nb->up_f1_len = (uint16_t)total;
            nb->up_f1_fid = dg[1];
            return;
        }
        (void)nb_emit_data(app, dg[0], dg[1], status,
                           dg + LWAC_DATA_HDR_LEN, enc_off - LWAC_DATA_HDR_LEN,
                           dg + enc_off, plain_len, nb->tun_enc);
        return;
    }
    if ((dg[0] & 0x01) != 0) {
        if (nb->up_f1_fid != 0 && dg[1] == nb->up_f1_fid) {
            uint8_t full[2048];
            size_t f1_len = nb->up_f1_len;
            size_t f2_pay = total - LWAC_DATA_HDR_LEN;
            size_t full_len = f1_len + f2_pay;
            nb->up_f1_fid = 0;
            if (full_len <= sizeof(full)) {
                memcpy(full, nb->up_f1, f1_len);
                if (f2_pay)
                    memcpy(full + f1_len, dg + LWAC_DATA_HDR_LEN, f2_pay);
                status = lw_be16(full + 4);
                if (lwapp_data_enc_offset(full, full_len, status, &enc_off) == 0) {
                    nb_relay_unfrag_up(app, (uint8_t)(full[0] & ~0x03u), status,
                                       full + LWAC_DATA_HDR_LEN, enc_off - LWAC_DATA_HDR_LEN,
                                       full + enc_off, full_len - enc_off, max_udp);
                }
            }
            return;
        }
        (void)nb_emit_data(app, dg[0], dg[1], status, NULL, 0,
                           dg + LWAC_DATA_HDR_LEN, total - LWAC_DATA_HDR_LEN, nb->tun_enc);
    }
}

void lwac_nb_handle_data(struct lwac_app *app, const uint8_t *dg, size_t len)
{
    struct lwac_nb *nb = &app->nb;
    uint8_t out[2048];
    uint16_t lw_len, status;
    size_t total, enc_off, enc_len, pad = 0, plain_len;
    int i;
    if (len < LWAC_DATA_HDR_LEN)
        return;
    lw_len = lw_be16(dg + 2);
    total = LWAC_DATA_HDR_LEN + (size_t)lw_len;
    if (total > len || total > sizeof(out))
        return;
    status = lw_be16(dg + 4);
    if (dg[0] == 0x30 && dg[1] == 0 && total >= 16 && status == LWAC_DATA_PMTU_ECHO) {
        if (nb->pmtu_state != 0 &&
            memcmp(dg + 6, nb->ap_mac, 6) == 0 &&
            lw_be16(dg + 12) == nb->pmtu_seq &&
            total + 28 == (size_t)nb->pmtu_cur) {
            int64_t now_ms = lwac_mono_ms();
            if (nb->pmtu_state == 2) {
                nb->pmtu_state = 0;
                nb->pmtu_cur = 0;
                nb->pmtu_tries = 0;
                nb->pmtu_next_ms = now_ms + LWAC_PMTU_VERIFY_MS;
                return;
            }
            nb->pmtu_lo = nb->pmtu_cur;
            if (nb->pmtu_lo >= nb->pmtu_hi || (nb->pmtu_hi - nb->pmtu_lo) < LWAC_PMTU_STEP) {
                nb_pmtu_converge(app, nb->pmtu_lo, now_ms);
            } else {
                uint16_t mid = (uint16_t)(((nb->pmtu_lo + nb->pmtu_hi) / 2) & ~7u);
                if (mid <= nb->pmtu_lo)
                    mid = (uint16_t)(nb->pmtu_lo + LWAC_PMTU_STEP);
                if (mid > nb->pmtu_hi)
                    mid = nb->pmtu_hi;
                nb->pmtu_cur = mid;
                nb->pmtu_tries = 0;
                nb_pmtu_send_cur(app, now_ms);
            }
        }
        return;
    }
    if ((dg[0] & 0x04) != 0 || (dg[0] & 0x38) == 0x30)
        return;
    if ((status & 0x1000) == 0) {
        (void)sb_send_data(app, dg, total);
        return;
    }
    if (!nb->keyed)
        return;
    if (lwapp_data_enc_offset(dg, total, status, &enc_off) != 0)
        return;
    enc_len = total - enc_off;
    if (enc_len == 0 || (enc_len & 15) != 0)
        return;
    memcpy(out, dg, total);
    if (lwac_aes_cbc_decrypt(nb->keys.mic_key, nb->keys.data_iv,
                             out + enc_off, enc_len, out + enc_off) != 0)
        return;
    for (i = (int)enc_len - 1; i >= (int)enc_len - 16 && i >= 0; i--) {
        if (out[enc_off + (size_t)i] == 0x80) {
            pad = enc_len - (size_t)i;
            break;
        }
        if (out[enc_off + (size_t)i] != 0)
            break;
    }
    if (pad >= enc_len)
        return;
    plain_len = enc_len - pad;
    lw_put_be16(out + 2, (uint16_t)((enc_off - LWAC_DATA_HDR_LEN) + plain_len));
    lw_put_be16(out + 4, (uint16_t)(status & ~0x1000u));
    (void)sb_send_data(app, out, enc_off + plain_len);
}

/* ---- Northbound control message handler ---- */

void lwac_nb_handle_ctrl(struct lwac_app *app, const uint8_t *dg, size_t len)
{
    struct lwac_nb *nb = &app->nb;
    uint8_t msg_type, seq;
    uint16_t elen;
    const uint8_t *body;

    if (len < LWAC_CTRL_HDR_LEN || dg[0] != LWAPP_CTRL_FLAGS)
        return;
    msg_type = dg[6];
    seq = dg[7];
    elen = lw_be16(dg + 8);
    if (LWAC_CTRL_HDR_LEN + elen > len)
        return;
    len = LWAC_CTRL_HDR_LEN + elen;
    body = dg + LWAC_CTRL_HDR_LEN;

    if (msg_type != LWAPP_MSG_ECHO_RSP && msg_type != LWAPP_MSG_REMOTE_IPC)
        lwac_log(app->nb.online ? 3 : 2, "nb rx type=0x%02x seq=%u elen=%u state=%d", msg_type, seq, elen, (int)nb->state);
    if (msg_type == LWAPP_MSG_DISC_RESP && nb->state == LWAC_ST_DISCOVERY) {
        size_t p = 0;
        int got_psk = 0, got_mac = 0;
        while (p + 3 <= elen) {
            uint8_t t = body[p];
            uint16_t l = lw_be16(body + p + 1);
            if (p + 3 + l > elen) break;
            if (t == LWAPP_EL_AC_ADDR && l >= 7) {
                memcpy(nb->ac_mac, body + p + 4, 6);
                got_mac = 1;
            } else if (t == LWAPP_EL_VENDOR && l >= 46) {
                const uint8_t *v = body + p + 3;
                size_t sp = 4;
                while (sp + 4 <= l) {
                    uint16_t sid = lw_be16(v + sp), sl = lw_be16(v + sp + 2);
                    if (sp + 4 + sl > l) break;
                    if (sid == 8 && lwac_auto_psk_recover(v + sp + 4, sl, nb->auto_psk) == 0)
                        got_psk = 1;
                    sp += 4 + sl;
                }
            }
            p += 3 + l;
        }
        if (got_psk && got_mac && app->sb.join_req_len >= LWAC_CTRL_HDR_LEN) {
            uint8_t jr[2048];
            size_t jlen = app->sb.join_req_len, jp = LWAC_CTRL_HDR_LEN;
            memcpy(jr, app->sb.join_req, jlen);
            memcpy(jr + 10, nb->sid, 4);
            jr[7] = nb->seq++;
            /* Replace AC Address (2) and Session ID (45) and XNonce (111) */
            lwac_rand(nb->xnonce_raw, 16);
            while (jp + 3 <= jlen) {
                uint8_t t = jr[jp];
                uint16_t l = lw_be16(jr + jp + 1);
                if (jp + 3 + l > jlen) break;
                if (t == LWAPP_EL_AC_ADDR && l >= 7)
                    memcpy(jr + jp + 4, nb->ac_mac, 6);
                else if (t == LWAPP_EL_SESSION_ID && l == 4)
                    memcpy(jr + jp + 3, nb->sid, 4);
                else if (t == LWAPP_EL_XNONCE && l == 16)
                    memcpy(jr + jp + 3, nb->xnonce_raw, 16);
                jp += 3 + l;
            }
            nb->state = LWAC_ST_JOIN;
            nb->next_action_ms = lwac_mono_ms() + 3000;
            nb_send_ctrl(app, jr, jlen);
        }
        return;
    }

    if (msg_type == LWAPP_MSG_JOIN_RESP && nb->state == LWAC_ST_JOIN) {
        size_t p = 0;
        uint8_t anonce_wire[16], has_a = 0, rk0[32], ack[128];
        const uint8_t *ver = NULL;
        size_t pos = LWAC_CTRL_HDR_LEN, alen = 0;
        while (p + 3 <= elen) {
            uint8_t t = body[p];
            uint16_t l = lw_be16(body + p + 1);
            if (p + 3 + l > elen) break;
            if (t == LWAPP_EL_ANONCE && l == 16) {
                memcpy(anonce_wire, body + p + 3, 16);
                has_a = 1;
            } else if (t == LWAPP_EL_WTP_DESC && l >= 12) {
                ver = body + p + 3 + 4;
            }
            p += 3 + l;
        }
        if (!has_a) return;
        lwac_compute_rk0(nb->auto_psk, 32, nb->sid, nb->ap_mac, nb->ac_mac, rk0);
        if (!lwac_verify_psk_mic(dg, len, rk0 + 16))
            return;
        app->sb.offered = ver && memcmp(ver, app->sb.ap_ver, 8) != 0;
        if (app->sb.offered)
            memcpy(app->sb.offer_ver, ver, 8);
        lwac_aes_ecb_dec16(rk0, anonce_wire, nb->anonce_raw);
        lwac_rand(nb->wnonce_raw, 16);
        lwac_aes_ecb_enc16(rk0, nb->wnonce_raw, nb->wnonce_wire);
        if (lwac_derive_session_keys(nb->auto_psk, 32, nb->sid, nb->ap_mac, nb->ac_mac,
                                     nb->anonce_raw, nb->xnonce_raw, nb->wnonce_wire, &nb->keys) != 0)
            return;
        ack[0] = LWAPP_CTRL_FLAGS; ack[1] = 0; ack[4] = 0; ack[5] = 0;
        ack[6] = LWAPP_MSG_JOIN_ACK; ack[7] = nb->seq++;
        memcpy(ack + 10, nb->sid, 4);
        ack[pos++] = LWAPP_EL_SESSION_ID; lw_put_be16(ack + pos, 4); pos += 2;
        memcpy(ack + pos, nb->sid, 4); pos += 4;
        ack[pos++] = LWAPP_EL_WNONCE; lw_put_be16(ack + pos, 16); pos += 2;
        memcpy(ack + pos, nb->wnonce_wire, 16); pos += 16;
        if (lwac_append_psk_mic(ack, pos, sizeof(ack), nb->keys.mic_key, &alen) == 0) {
            nb->state = LWAC_ST_JOIN_CFM;
            nb->next_action_ms = lwac_mono_ms() + 3000;
            nb_send_ctrl(app, ack, alen);
        }
        return;
    }

    if (msg_type == LWAPP_MSG_JOIN_CFM && nb->state == LWAC_ST_JOIN_CFM) {
        if (!lwac_verify_psk_mic(dg, len, nb->keys.mic_key))
            return;
        nb->keyed = 1;
        nb->state = LWAC_ST_CONFIG;
        if (app->sb.offered) {
            /* This session is for the image: the AP asks for it once it joined again */
            const uint8_t *v = app->sb.offer_ver;
            lwac_log(1, "the controller offers firmware %u.%u.%u.%u.%u: the AP is to join again for it", v[0], v[1], v[2], v[3], lw_be32(v + 4));
            nb->online = 1;
            nb->missed_echo = 0;
            nb->backoff_ms = 2000;
            nb->last_echo_sent_ms = lwac_mono_ms();
            lwac_sb_leave(app);
            return;
        }
        if (app->sb.cfg_req_len > 0) {
            nb->next_action_ms = lwac_mono_ms() + 5000;
            lwac_nb_send_encrypted(app, LWAPP_MSG_CFG_REQ, nb->seq++,
                                   app->sb.cfg_req, app->sb.cfg_req_len);
        }
        return;
    }

    /* Post-join encrypted messages from upstream controller */
    if (!nb->keyed || elen < LWAC_CCM_TAG_LEN)
        return;
    {
        size_t plen = elen - LWAC_CCM_TAG_LEN;
        uint8_t aad[8], *plain = malloc(plen ? plen : 1);
        uint8_t *full = NULL;
        size_t full_len = 0;
        int rc, missed;
        if (!plain) return;
        memcpy(aad, dg + 6, 8);
        lw_put_be16(aad + 2, (uint16_t)plen);
        if (lwac_aes_ccm_decrypt(nb->keys.mic_key, nb->keys.ccm_nonce,
                                 aad, 8, body, elen, plain, LWAC_CCM_TAG_LEN) != 0) {
            free(plain);
            return;
        }
        /* It was the controller, which is there */
        nb->last_rx_ms = lwac_mono_ms();
        missed = nb->missed_echo;
        nb->probing = nb->missed_echo = 0;
        rc = lwac_reasm_add(&nb->reasm, msg_type, seq, plain, plen, &full, &full_len);
        free(plain);
        if (rc != 1)
            return;

        if (msg_type == LWAPP_MSG_CFG_RESP) {
            enum lwac_profile prof = lwac_profile_from_ver(app->sb.ap_ver);
            uint8_t h[32], te = 0;
            int changed, live;
            uint8_t which = 0;
            lwac_patch_sysinfo_keep_ac(full, full_len, prof);
            if (lwac_extract_clear_sysinfo_tun_enc(full, full_len, prof, &te))
                nb->tun_enc = te;
            memcpy(app->cache.ap_mac, app->sb.ap_mac, 6);
            memcpy(app->cache.ap_ver, app->sb.ap_ver, 8);
            app->cache.profile = prof;
            live = app->sb.applied_cfg_valid && memcmp(app->sb.applied_cfg_hash, app->cache.cfg_resp_hash, 32) == 0 &&
                   app->sb.chg_st_req_len && !app->sb.radios_off &&
                   lwac_cfg_only_live(app->cache.cfg_resp, app->cache.cfg_resp_len, full, full_len, prof, &which);
            app->sb.owed = 0;
            changed = lwac_cache_set_cfg_resp(&app->cache, full, full_len);
            /* Its plan follows. Until then the networks are those it named last, and no file is for this configuration */
            if (changed == 1)
                memset(app->cache.plan.id, 0, sizeof(app->cache.plan.id));
            if (changed > 0)
                lwac_cache_save(&app->cache, app->cache_path);
            lwac_hash_cfg_resp(full, full_len, prof, h);

            nb->state = LWAC_ST_RUN;
            nb->online = 1;
            nb->missed_echo = 0;
            nb->backoff_ms = 2000;
            nb->last_echo_sent_ms = lwac_mono_ms();
            lwac_nb_send_data_keepalive(app, nb->last_echo_sent_ms);
            lwac_nb_pmtu_start(app, nb->last_echo_sent_ms);
            /* The controller sets the rest: two at once would mix an old configuration into its own */
            lwac_replay_stop(app);
            ask_plan(app);
            lwac_store_begin(app);
            lwac_log(2, "northbound RUN (cfg=%zuB changed=%d)", full_len, changed);

            if (app->pending_cfg_resp) {
                if (lwac_radar_holds(app)) {
                    uint8_t *cfg = malloc(full_len);
                    if (cfg) {
                        memcpy(cfg, full, full_len);
                        lwac_radar_open(app, cfg, full_len);
                        app->radar_open = 1;
                        lwac_sb_send_encrypted(app, LWAPP_MSG_CFG_RESP, app->pending_cfg_seq, cfg, full_len);
                        free(cfg);
                    } else {
                        lwac_sb_send_encrypted(app, LWAPP_MSG_CFG_RESP, app->pending_cfg_seq, full, full_len);
                    }
                } else {
                    lwac_sb_send_encrypted(app, LWAPP_MSG_CFG_RESP, app->pending_cfg_seq, full, full_len);
                }
                memcpy(app->sb.applied_cfg_hash, h, 32);
                app->sb.applied_cfg_valid = 1;
                app->pending_cfg_resp = 0;
                app->sb.state = LWAC_ST_RUN;
                app->sb.out_seq = 0;
            } else if (app->sb.state == LWAC_ST_RUN &&
                       (!app->sb.applied_cfg_valid || memcmp(app->sb.applied_cfg_hash, h, 32) != 0)) {
                /* In RUN apmgr sends no Change State for it, and without that the controller sends no networks: the stored one follows */
                if (live) {
                    /* The controller sends them itself, once it has taken the AP over; an older one does not */
                    lwac_log(2, "only settings a running AP takes changed meanwhile");
                    app->sb.owed = which;
                    app->sb.owed_sent = 0;
                    app->sb.owed_by_ms = lwac_mono_ms() + OWED_WAIT_MS;
                    memcpy(app->sb.owed_hash, h, 32);
                    app->store.hand_over = 1;
                    lwac_store_change_state(app);
                } else {
                    lwac_log(1, "the configuration changed meanwhile: the AP is to join again for it");
                    lwac_sb_leave(app);
                }
            } else {
                lwac_log(2, "upstream cfg unchanged; zero-drop reconnect");
                app->store.hand_over = 1;
                lwac_store_change_state(app);
            }
        } else if (msg_type == LWAPP_MSG_WLAN_REQ) {
            handle_nb_wlan_req(app, seq, full, full_len);
        } else if (msg_type == LWAPP_MSG_CFG_UPD_REQ) {
            enum lwac_profile prof = lwac_profile_from_ver(app->sb.ap_ver);
            uint8_t te = 0;
            lwac_patch_sysinfo_keep_ac(full, full_len, prof);
            if (lwac_extract_clear_sysinfo_tun_enc(full, full_len, prof, &te))
                nb->tun_enc = te;
            if (lwac_cache_note_vlan_keys(&app->cache, msg_type, full, full_len))
                lwac_cache_save(&app->cache, app->cache_path);
            if (app->sb.state == LWAC_ST_RUN) {
                lwac_sb_note_update(app, seq, full, full_len);
                if (lwac_radar_holds(app)) {
                    lwac_radar_open(app, full, full_len);
                    app->radar_open = 1;
                }
                lwac_sb_send_encrypted(app, msg_type, seq, full, full_len);
            }
            keep_off_update(&app->sb, full, full_len);
        } else if (msg_type == LWAPP_MSG_ECHO_RSP) {
            /* Only the answer to the last one is sure to be later than the reports before it */
            if (missed == 1)
                lwac_store_confirmed(app, nb->last_echo_sent_ms);
        } else if (msg_type == LWAC_MSG_STORED) {
            uint8_t rc[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, 0 }, was[32];
            int noted;
            nb->plan_came = 1;
            memcpy(was, app->cache.cfg_resp_hash, 32);
            noted = lwac_cache_note_settings(&app->cache, full, full_len);
            /* The AP has them already: no reason to join again when the controller is back */
            if (noted > 0 && app->sb.applied_cfg_valid && memcmp(app->sb.applied_cfg_hash, was, 32) == 0)
                memcpy(app->sb.applied_cfg_hash, app->cache.cfg_resp_hash, 32);
            if (app->sb.owed && memcmp(app->sb.owed_hash, was, 32) == 0)
                memcpy(app->sb.owed_hash, app->cache.cfg_resp_hash, 32);
            if (lwac_cache_note_plan(&app->cache, full, full_len) || noted > 0 || app->unsaved)
                app->unsaved = lwac_cache_save(&app->cache, app->cache_path) != 0;
            rc[6] = noted < 0 || app->unsaved;
            if (rc[6])
                lwac_log(1, "the controller's plan is not kept: %s", noted < 0 ? "its settings do not fit" : "not written");
            lwac_nb_send_encrypted(app, LWAC_MSG_STORED_RSP, seq, rc, sizeof(rc));
        } else if (msg_type == LWAPP_MSG_IMG_REQ) {
            /* The AP has no configuration on this session: it asks for the image right after its join */
            lwac_sb_send_encrypted(app, msg_type, seq, full, full_len);
        } else if (msg_type == LWAPP_MSG_REMOTE_IPC ||
                   msg_type == LWAPP_MSG_RESET_REQ ||
                   msg_type == LWAPP_MSG_MOB_REQ ||
                   msg_type == LWAPP_MSG_CLI_LIM_REQ) {
            if (msg_type == LWAPP_MSG_MOB_REQ) {
                app->sb.mob_ours[seq >> 5] &= ~(1u << (seq & 31));
                lwac_sta_note_mobile(app, full, full_len);
            }
            if (app->sb.state == LWAC_ST_RUN)
                lwac_sb_send_encrypted(app, msg_type, seq, full, full_len);
        }
        free(full);
    }
}

void lwac_nb_tick(struct lwac_app *app, int64_t now_ms)
{
    struct lwac_nb *nb = &app->nb;

    lwac_sb_leave_if_owed(app, now_ms);
    /* Offline boot grace timer: if southbound waits for 0x0b and upstream hasn't answered, replay cache */
    if (app->pending_cfg_resp && !nb->online &&
        (now_ms - app->sb_cfg_req_at_ms) >= app->offline_grace_ms) {
        lwac_log(2, "upstream unreachable after %dms; replaying cached config offline",
                 app->offline_grace_ms);
        lwac_sb_replay_offline_config(app);
    }

    if (!nb->enabled || app->sb.disc_req_len < LWAC_CTRL_HDR_LEN || app->sb.join_req_len < LWAC_CTRL_HDR_LEN)
        return;

    if (nb->online) {
        if (now_ms - nb->last_ka_sent_ms >= NB_KA_INTERVAL_MS)
            lwac_nb_send_data_keepalive(app, now_ms);
        nb_pmtu_tick(app, now_ms);
        /* An AP that is being set up cannot wait a minute for the controller to be given up */
        int soon = (app->pending_cfg_resp || app->sb.radios_off) && now_ms - nb->last_rx_ms >= NB_PROBE_MS;
        if (soon && !nb->probing) {
            nb->missed_echo = 0;
            nb->last_echo_sent_ms = now_ms - NB_PROBE_MS;
        }
        nb->probing = soon;
        if (now_ms - nb->last_echo_sent_ms >= (soon ? NB_PROBE_MS : NB_ECHO_INTERVAL_MS)) {
            nb->last_echo_sent_ms = now_ms;
            if (nb->missed_echo >= NB_ECHO_TRIES) {
                lwac_log(1, "upstream lost (%d echoes without an answer); running disconnected",
                         nb->missed_echo);
                lwac_nb_reset(nb);
                nb->told_other = 0;
                app->sb.offered = 0;
                nb->next_action_ms = now_ms + nb->backoff_ms;
                lwac_replay_finish(app);
                return;
            }
            nb->missed_echo++;
            lwac_nb_send_encrypted(app, LWAPP_MSG_ECHO_REQ, nb->seq++, NULL, 0);
            if (!soon && !nb->plan_came)
                ask_plan(app);
        }
        return;
    }

    /* Not before the AP has its offline configuration whole: its radios are off until the last message of it */
    if (now_ms < nb->next_action_ms || app->replay)
        return;

    /* An AP that joined the controller itself must not lose that session to this one */
    if (now_ms - app->sb.last_rx_ms >= SB_GONE_MS)
        return;

    /* Start / retry upstream Discovery */
    {
        uint8_t dr[2048];
        size_t dlen = app->sb.disc_req_len;
        lwac_nb_reset(nb);
        lwac_rand(nb->sid, 4);
        nb->sid_u32 = lw_be32(nb->sid);
        memcpy(nb->ap_mac, app->sb.ap_mac, 6);
        memcpy(dr, app->sb.disc_req, dlen);
        memcpy(dr + 10, nb->sid, 4);
        dr[7] = nb->seq++;
        nb->state = LWAC_ST_DISCOVERY;
        nb_send_ctrl(app, dr, dlen);
        nb->next_action_ms = now_ms + nb->backoff_ms;
        if (nb->backoff_ms < 30000)
            nb->backoff_ms *= 2;
    }
}
