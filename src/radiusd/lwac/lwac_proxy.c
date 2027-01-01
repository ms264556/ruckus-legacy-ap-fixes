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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "lwac.h"

#define NB_ECHO_INTERVAL_MS 15000
#define NB_ECHO_TRIES       4
#define NB_PROBE_MS         2000    /* between echoes while something waits for a controller that is silent */
#define SB_GONE_MS          45000

static int nb_send_raw(struct lwac_app *app, int is_data, const uint8_t *buf, size_t len)
{
    int fd;
    struct sockaddr_in *dst;
    if (app->test_nb_send)
        return app->test_nb_send(app->test_ctx, is_data, buf, len);
    fd = is_data ? app->nb.fd_data : app->nb.fd_ctrl;
    dst = is_data ? &app->nb.up_data : &app->nb.up_ctrl;
    if (fd < 0)
        return -1;
    return sendto(fd, buf, len, 0, (struct sockaddr *)dst, sizeof(*dst)) == (ssize_t)len ? 0 : -1;
}

int lwac_nb_open(struct lwac_nb *nb, const char *upstream_ip)
{
    memset(nb, 0, sizeof(*nb));
    nb->fd_ctrl = nb->fd_data = -1;
    if (!upstream_ip || !*upstream_ip)
        return 0;
    nb->fd_ctrl = socket(AF_INET, SOCK_DGRAM, 0);
    nb->fd_data = socket(AF_INET, SOCK_DGRAM, 0);
    if (nb->fd_ctrl < 0 || nb->fd_data < 0) {
        lwac_nb_close(nb);
        return -1;
    }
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
    nb->missed_echo = 0;
    nb->asked = nb->probing = nb->plan_came = 0;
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
    return nb_send_raw(app, 0, dgram, total);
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

int lwac_nb_send_data(struct lwac_app *app, const uint8_t *dgram, size_t len)
{
    return nb_send_raw(app, 1, dgram, len);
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
            nb_send_raw(app, 0, jr, jlen);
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
            nb_send_raw(app, 0, ack, alen);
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
        nb->asked = nb->probing = nb->missed_echo = 0;
        rc = lwac_reasm_add(&nb->reasm, msg_type, seq, plain, plen, &full, &full_len);
        free(plain);
        if (rc != 1)
            return;

        if (msg_type == LWAPP_MSG_CFG_RESP) {
            enum lwac_profile prof = lwac_profile_from_ver(app->sb.ap_ver);
            uint8_t h[32];
            int changed, live;
            uint8_t which = 0;
            lwac_patch_sysinfo_keep_ac(full, full_len, prof);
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
            lwac_patch_sysinfo_keep_ac(full, full_len, prof);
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

void lwac_nb_handle_data(struct lwac_app *app, const uint8_t *dg, size_t len)
{
    /* Offline-first: lwac owns every client sign-in; ignore controller-originated data frames. */
    (void)app;
    (void)dg;
    (void)len;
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
        /* A client that signs in, or an AP that is being set up, cannot wait a minute for the controller to be given up */
        int soon = (nb->asked || app->pending_cfg_resp || app->sb.radios_off) && now_ms - nb->last_rx_ms >= NB_PROBE_MS;
        if (soon && !nb->probing) {
            nb->missed_echo = 0;
            nb->last_echo_sent_ms = now_ms - NB_PROBE_MS;
        }
        nb->probing = soon;
        if (now_ms - nb->last_echo_sent_ms >= (soon ? NB_PROBE_MS : NB_ECHO_INTERVAL_MS)) {
            nb->last_echo_sent_ms = now_ms;
            if (nb->missed_echo >= NB_ECHO_TRIES) {
                lwac_log(1, "upstream lost (%d echoes without an answer); switching to offline auth",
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
        nb_send_raw(app, 0, dr, dlen);
        nb->next_action_ms = now_ms + nb->backoff_ms;
        if (nb->backoff_ms < 30000)
            nb->backoff_ms *= 2;
    }
}
