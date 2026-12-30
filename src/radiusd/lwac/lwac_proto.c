// SPDX-License-Identifier: MIT
/*
 * lwac_proto.c - Southbound LWAPP AC state machine (apmgr <-> lwac).
 * Terminates Discovery / Join / Configure / RUN locally, fragments post-join messages with elem 252
 * (985-byte chunks, LE last flag 01 00), rewrites SysInfo 0x550=0, 0x551=1 to preserve primary/secondary
 * controller IPs, and replays cached 0x0b/0x25 blobs on offline boot.
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lwac.h"

/* ---- Element 252 reassembly ---- */

void lwac_reasm_reset(struct lwac_reasm *r)
{
    int i;
    for (i = 0; i < LWAC_MAX_FRAGS; i++) {
        if (r->parts[i]) {
            free(r->parts[i]);
            r->parts[i] = NULL;
        }
        r->got[i] = 0;
        r->part_len[i] = 0;
    }
    r->active = 0;
    r->count = 0;
}

int lwac_reasm_add(struct lwac_reasm *r, uint8_t msg_type, uint8_t seq,
                   const uint8_t *elems, size_t elems_len,
                   uint8_t **out_buf, size_t *out_len)
{
    uint16_t flen;
    uint8_t idx, cnt, last;
    const uint8_t *pay;
    size_t total = 0, off = 0;
    int i;

    if (elems_len < LWAC_FRAG_HDR_LEN || elems[0] != LWAPP_EL_CFG_FRAG ||
        lw_be16(elems + 1) != 8) {
        /* Unfragmented */
        uint8_t *b = malloc(elems_len ? elems_len : 1);
        if (!b) return -1;
        if (elems_len) memcpy(b, elems, elems_len);
        *out_buf = b;
        *out_len = elems_len;
        return 1;
    }
    flen = lw_be16(elems + 5);
    idx = elems[7];
    cnt = elems[8];
    last = elems[9] != 0;
    if (cnt == 0 || cnt > LWAC_MAX_FRAGS || idx >= cnt ||
        LWAC_FRAG_HDR_LEN + flen > elems_len || last != (idx == cnt - 1))
        return -1;
    pay = elems + LWAC_FRAG_HDR_LEN;

    if (!r->active || r->msg_type != msg_type || r->seq != seq || r->count != cnt) {
        lwac_reasm_reset(r);
        r->active = 1;
        r->msg_type = msg_type;
        r->seq = seq;
        r->count = cnt;
    }
    if (r->parts[idx]) free(r->parts[idx]);
    r->parts[idx] = malloc(flen ? flen : 1);
    if (!r->parts[idx]) return -1;
    if (flen) memcpy(r->parts[idx], pay, flen);
    r->part_len[idx] = flen;
    r->got[idx] = 1;

    for (i = 0; i < cnt; i++) {
        if (!r->got[i]) return 0;
        total += r->part_len[i];
    }
    *out_buf = malloc(total ? total : 1);
    if (!*out_buf) {
        lwac_reasm_reset(r);
        return -1;
    }
    for (i = 0; i < cnt; i++) {
        if (r->part_len[i]) {
            memcpy(*out_buf + off, r->parts[i], r->part_len[i]);
            off += r->part_len[i];
        }
    }
    *out_len = total;
    lwac_reasm_reset(r);
    return 1;
}

/* ---- Southbound raw/encrypted senders ---- */

static int sb_send_raw(struct lwac_app *app, const uint8_t *buf, size_t len)
{
    return app->test_sb_send
        ? app->test_sb_send(app->test_ctx, 0, buf, len)
        : lwac_transport_send(&app->tr, 0, buf, len);
}

static int sb_send_one_frag(struct lwac_app *app, uint8_t msg_type, uint8_t seq,
                            const uint8_t *blk, size_t blk_len)
{
    uint8_t dgram[2048], aad[8];
    size_t enc_len = blk_len + LWAC_CCM_TAG_LEN;
    size_t total = LWAC_CTRL_HDR_LEN + enc_len;
    if (total > sizeof(dgram) || !app->sb.keyed)
        return -1;
    dgram[0] = LWAPP_CTRL_FLAGS;
    dgram[1] = 0;
    lw_put_be16(dgram + 2, (uint16_t)(total - 6));
    dgram[4] = 0; dgram[5] = 0;
    dgram[6] = msg_type;
    dgram[7] = seq;
    lw_put_be16(dgram + 8, (uint16_t)enc_len);
    memcpy(dgram + 10, app->sb.sid, 4);

    memcpy(aad, dgram + 6, 8);
    lw_put_be16(aad + 2, (uint16_t)blk_len); /* plaintext length in AAD */
    if (lwac_aes_ccm_encrypt(app->sb.keys.mic_key, app->sb.keys.ccm_nonce,
                             aad, 8, blk, blk_len, dgram + LWAC_CTRL_HDR_LEN,
                             LWAC_CCM_TAG_LEN) != 0)
        return -1;
    return sb_send_raw(app, dgram, total);
}

int lwac_sb_send_encrypted(struct lwac_app *app, uint8_t msg_type, uint8_t seq,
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
        lw_put_le16(blk + 9, (uint16_t)(i == cnt - 1 ? 1 : 0)); /* LE 01 00 */
        if (flen) memcpy(blk + LWAC_FRAG_HDR_LEN, payload + off, flen);
        if (sb_send_one_frag(app, msg_type, seq, blk, LWAC_FRAG_HDR_LEN + flen) != 0)
            return -1;
    }
    return 0;
}

int lwac_sb_send_mob_req(struct lwac_app *app, const uint8_t *elems, size_t elems_len)
{
    uint8_t seq;
    if (app->sb.state != LWAC_ST_RUN)
        return -1;
    seq = app->sb.out_seq++;
    return lwac_sb_send_encrypted(app, LWAPP_MSG_MOB_REQ, seq, elems, elems_len);
}

/* ---- Discovery Response builder (matching LwappAccessController.Join.cs) ---- */

static size_t put_el(uint8_t *out, uint8_t type, const uint8_t *val, size_t len)
{
    out[0] = type;
    lw_put_be16(out + 1, (uint16_t)len);
    memcpy(out + 3, val, len);
    return 3 + len;
}

int lwac_build_disc_resp(const struct lwac_sb *sb, uint8_t seq, const uint8_t sid[4],
                         uint32_t peer_ip_n, uint8_t *out, size_t cap, size_t *out_len)
{
    static const uint8_t ac_desc[18] = {
        0x03, 0,0,0, 0,0,0,0, 0,0,0, 0x0f, 0xa0, 0,0,0, 0x05, 0
    };
    static const uint8_t ipv6_ctrl[18] = {
        0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0, 1
    };
    static const uint8_t zero16[16] = {0};
    uint8_t ac_addr[7], ctrl_v4[6], vnd[49], wtp_desc[16];
    size_t pos = LWAC_CTRL_HDR_LEN, vlen;
    int is_unleashed = (sb->ap_ver[0] == 200);
    int is_zd9 = (sb->ap_ver[0] == 9 && (sb->ap_ver[1] == 8 || sb->ap_ver[1] == 12));

    if (cap < 256)
        return -1;
    ac_addr[0] = 0;
    memcpy(ac_addr + 1, sb->ac_mac, 6);
    memcpy(ctrl_v4, &peer_ip_n, 4);
    ctrl_v4[4] = 0;
    ctrl_v4[5] = 1;

    vnd[0] = 0x00; vnd[1] = 0x16; vnd[2] = 0x81; vnd[3] = 0x68;
    lw_put_be16(vnd + 4, 8);
    lw_put_be16(vnd + 6, 38);
    memcpy(vnd + 8, sb->sec_info, 38);
    vlen = 46;
    if (is_unleashed) {
        lw_put_be16(vnd + vlen, 0x0036);
        vnd[vlen + 2] = 0x04;
        vlen += 3;
    }

    memset(wtp_desc, 0, sizeof(wtp_desc));
    memcpy(wtp_desc + 4, sb->ap_ver, 8);

    out[0] = LWAPP_CTRL_FLAGS;
    out[1] = 0;
    out[4] = 0; out[5] = 0;
    out[6] = LWAPP_MSG_DISC_RESP;
    out[7] = seq;
    memcpy(out + 10, sid, 4);

    pos += put_el(out + pos, LWAPP_EL_AC_ADDR, ac_addr, sizeof(ac_addr));
    pos += put_el(out + pos, LWAPP_EL_AC_DESC, ac_desc, sizeof(ac_desc));
    pos += put_el(out + pos, LWAPP_EL_AC_NAME, (const uint8_t *)"lwac", 4);
    pos += put_el(out + pos, LWAPP_EL_MGR_CTRL_V4, ctrl_v4, sizeof(ctrl_v4));
    pos += put_el(out + pos, LWAPP_EL_VENDOR, vnd, vlen);
    pos += put_el(out + pos, LWAPP_EL_MGR_CTRL_V6, ipv6_ctrl, sizeof(ipv6_ctrl));
    pos += put_el(out + pos, LWAPP_EL_WTP_DESC, wtp_desc, sizeof(wtp_desc));
    pos += put_el(out + pos, LWAPP_EL_MGR_MGMT_V4, (const uint8_t *)&peer_ip_n, 4);
    if (!is_zd9)
        pos += put_el(out + pos, LWAPP_EL_MGR_MGMT_V6, zero16, sizeof(zero16));

    lw_put_be16(out + 2, (uint16_t)(pos - 6));
    lw_put_be16(out + 8, (uint16_t)(pos - LWAC_CTRL_HDR_LEN));
    *out_len = pos;
    return 0;
}

void lwac_sb_commit_applied_wlan(struct lwac_sb *sb, uint8_t radio, uint16_t wid,
                                 const uint8_t hash[32])
{
    int i, slot = -1;
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        if (sb->applied_wlan_valid[i] &&
            sb->applied_wlan_radio[i] == radio && sb->applied_wlan_id[i] == wid) {
            slot = i;
            break;
        }
        if (!sb->applied_wlan_valid[i] && slot < 0)
            slot = i;
    }
    if (slot >= 0) {
        sb->applied_wlan_valid[slot] = 1;
        sb->applied_wlan_radio[slot] = radio;
        sb->applied_wlan_id[slot] = wid;
        memcpy(sb->applied_wlan_hash[slot], hash, 32);
    }
}

static void record_applied_wlan(struct lwac_sb *sb, uint8_t radio, uint16_t wid,
                                const uint8_t *payload, size_t len)
{
    uint8_t h[32];
    lwac_sha256(payload, len, h);
    lwac_sb_commit_applied_wlan(sb, radio, wid, h);
}

void lwac_sb_replay_offline_config(struct lwac_app *app)
{
    struct lwac_sb *sb = &app->sb;
    int i;
    if (!app->cache.valid) {
        /* Minimal accepted Configure Response with Result Code 0 + bookkeeping */
        uint8_t min_cfg[4 + 3 + 4 + 3 + 8];
        static const uint8_t rc0[4] = {0};
        static const uint8_t bk[8] = { 0x00, 0x16, 0x81, 0x68, 0x00, 0x03, 0x01, 0x00 };
        size_t pos = 0;
        pos += put_el(min_cfg + pos, LWAPP_EL_RESULT, rc0, 4);
        pos += put_el(min_cfg + pos, LWAPP_EL_VENDOR, bk, sizeof(bk));
        lwac_sb_send_encrypted(app, LWAPP_MSG_CFG_RESP, app->pending_cfg_seq, min_cfg, pos);
        app->pending_cfg_resp = 0;
        sb->state = LWAC_ST_RUN;
        sb->out_seq = 0;
        lwac_log(2, "southbound RUN (no cache yet)");
        return;
    }
    /* Copy cached 0x0b, ensure SysInfo keep_ac=1, send to apmgr */
    {
        uint8_t *cfg = malloc(app->cache.cfg_resp_len);
        if (!cfg) return;
        memcpy(cfg, app->cache.cfg_resp, app->cache.cfg_resp_len);
        lwac_patch_sysinfo_keep_ac(cfg, app->cache.cfg_resp_len, app->cache.profile);
        lwac_sb_send_encrypted(app, LWAPP_MSG_CFG_RESP, app->pending_cfg_seq, cfg, app->cache.cfg_resp_len);
        lwac_hash_cfg_resp(cfg, app->cache.cfg_resp_len, sb->applied_cfg_hash);
        sb->applied_cfg_valid = 1;
        free(cfg);
    }
    app->pending_cfg_resp = 0;
    sb->state = LWAC_ST_RUN;
    sb->out_seq = 0;
    sb->offline_replayed = 1;
    if (lwac_replay_start(app) == 0) {
        lwac_log(2, "southbound RUN (offline, with the controller's messages of a join)");
        return;
    }
    /* Replay cached 0x25 WLAN Configure Requests (+ Update WLAN for GTK/IGTK on ZD 10.1.2/9.x) */
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        struct lwac_wlan_blob *wb = &app->cache.wlans[i];
        if (!wb->used) continue;
        lwac_sb_send_encrypted(app, LWAPP_MSG_WLAN_REQ, sb->out_seq++, wb->data, wb->len);
        record_applied_wlan(sb, wb->radio, wb->wlan_id, wb->data, wb->len);
        if (wb->have_gtk || wb->have_igtk) {
            static const uint8_t cfg_cmp[8] = { 0x00, 0x16, 0x81, 0x68, 0x00, 0x03, 0x01, 0x00 };
            uint8_t upd[3 + 43 + 3 + 8], val[43];
            if (wb->have_gtk) {
                memset(val, 0, sizeof(val));
                val[0] = wb->radio;
                lw_put_be16(val + 1, wb->wlan_id);
                lw_put_be32(val + 3, 4); /* CCMP */
                memcpy(val + 7, wb->gtk, 16);
                val[39] = wb->gtk_id;
                lw_put_be16(val + 41, (uint16_t)((wb->radio == 0 ? 0x0421 : 0x0001) | 0x0010));
                put_el(upd, LWAPP_EL_UPD_WLAN, val, sizeof(val));
                put_el(upd + 3 + 43, LWAPP_EL_VENDOR, cfg_cmp, sizeof(cfg_cmp));
                lwac_sb_send_encrypted(app, LWAPP_MSG_WLAN_REQ, sb->out_seq++, upd, sizeof(upd));
            }
            if (wb->have_igtk) {
                memset(val, 0, sizeof(val));
                val[0] = wb->radio;
                lw_put_be16(val + 1, wb->wlan_id);
                lw_put_be32(val + 3, 8); /* BIP */
                memcpy(val + 7, wb->igtk, 16);
                val[39] = wb->igtk_id;
                lw_put_be16(val + 41, (uint16_t)((wb->radio == 0 ? 0x0421 : 0x0001) | 0x0010));
                put_el(upd, LWAPP_EL_UPD_WLAN, val, sizeof(val));
                put_el(upd + 3 + 43, LWAPP_EL_VENDOR, cfg_cmp, sizeof(cfg_cmp));
                lwac_sb_send_encrypted(app, LWAPP_MSG_WLAN_REQ, sb->out_seq++, upd, sizeof(upd));
            }
        }
    }
    for (i = 0; i < LWAC_MAX_WLANS; i++)
        if (app->cache.vkeys[i].used)
            lwac_sb_send_encrypted(app, app->cache.vkeys[i].msg_type, sb->out_seq++,
                                   app->cache.vkeys[i].data, app->cache.vkeys[i].len);
    lwac_log(2, "southbound RUN (replayed cached 0x0b + WLANs offline)");
}

/* ---- Southbound control message handler ---- */

static void on_disc_req(struct lwac_app *app, const uint8_t *dg, size_t len, uint8_t seq, uint32_t sid)
{
    struct lwac_sb *sb = &app->sb;
    const uint8_t *el = dg + LWAC_CTRL_HDR_LEN;
    size_t elen = len - LWAC_CTRL_HDR_LEN, p = 0;
    uint8_t req_sid[4], resp[512];
    size_t rlen = 0;

    if (len <= sizeof(sb->disc_req)) {
        memcpy(sb->disc_req, dg, len);
        sb->disc_req_len = len;
    }
    while (p + 3 <= elen) {
        uint8_t t = el[p];
        uint16_t l = lw_be16(el + p + 1);
        if (p + 3 + l > elen) break;
        if (t == LWAPP_EL_BOARD_DATA && l >= 6)
            memcpy(sb->ap_mac, el + p + 3 + l - 6, 6);
        else if (t == LWAPP_EL_WTP_DESC && l >= 12)
            memcpy(sb->ap_ver, el + p + 3 + 4, 8);
        p += 3 + l;
    }
    lw_put_be32(req_sid, sid);
    if (!sb->ac_mac[0] && !sb->ac_mac[1] && !sb->ac_mac[2]) {
        /* Match RuckusMiniController's default AC MAC so apmgr's last-ZD preference tie-breaks to lwac */
        sb->ac_mac[0] = 0x02; sb->ac_mac[1] = 0x52; sb->ac_mac[2] = 0x4d;
        sb->ac_mac[3] = 0x43; sb->ac_mac[4] = 0x00; sb->ac_mac[5] = 0x01;
        if (app->auth.has_ac_mac)
            memcpy(sb->ac_mac, app->auth.ac_mac, 6);
    }
    if (lwac_auto_psk_generate(sb->auto_psk, sb->sec_info) != 0)
        return;
    /* Keep active encrypted session alive when apmgr sends background Discovery Requests in RUN */
    if (!sb->keyed) {
        memcpy(sb->sid, req_sid, 4);
        sb->sid_u32 = sid;
        sb->have_xnonce = 0;
        sb->state = LWAC_ST_DISCOVERY;
    }
    if (lwac_build_disc_resp(sb, seq, req_sid, app->tr.peer_ip_n, resp, sizeof(resp), &rlen) == 0) {
        char hx[130];
        size_t i, dn = rlen < 64 ? rlen : 64;
        for (i = 0; i < dn; i++)
            sprintf(hx + i * 2, "%02x", resp[i]);
        hx[dn * 2] = '\0';
        lwac_log(2, "sb tx DISC_RESP seq=%u len=%zu sid=%08x ver=%u.%u.%u.%u build=%u mac=%02x:%02x:%02x:%02x:%02x:%02x",
                 seq, rlen, sid, sb->ap_ver[0], sb->ap_ver[1], sb->ap_ver[2], sb->ap_ver[3],
                 lw_be32(sb->ap_ver + 4),
                 sb->ap_mac[0], sb->ap_mac[1], sb->ap_mac[2], sb->ap_mac[3], sb->ap_mac[4], sb->ap_mac[5]);
        lwac_log(3, "DISC_RESP[0..%zu]: %s", dn, hx);
        sb_send_raw(app, resp, rlen);
    }
}

static void on_join_req(struct lwac_app *app, const uint8_t *dg, size_t len, uint8_t seq, uint32_t sid)
{
    struct lwac_sb *sb = &app->sb;
    const uint8_t *el = dg + LWAC_CTRL_HDR_LEN;
    size_t elen = len - LWAC_CTRL_HDR_LEN, p = 0;
    uint8_t req_sid[4], xnonce[16], has_x = 0;
    uint8_t rk0[32], wire_anonce[16], wtp_desc[16], resp[256];
    size_t pos = LWAC_CTRL_HDR_LEN, rlen = 0;
    static const uint8_t rc0[4] = {0};

    if (len <= sizeof(sb->join_req)) {
        memcpy(sb->join_req, dg, len);
        sb->join_req_len = len;
    }
    while (p + 3 <= elen) {
        uint8_t t = el[p];
        uint16_t l = lw_be16(el + p + 1);
        if (p + 3 + l > elen) break;
        if (t == LWAPP_EL_XNONCE && l == 16) {
            memcpy(xnonce, el + p + 3, 16);
            has_x = 1;
        } else if (t == LWAPP_EL_WTP_DESC && l >= 12) {
            memcpy(sb->ap_ver, el + p + 3 + 4, 8);
        }
        p += 3 + l;
    }
    if (!has_x) return;
    if (!sb->have_xnonce || memcmp(sb->xnonce, xnonce, 16) != 0) {
        lwac_rand(sb->anonce, 16);
        memcpy(sb->xnonce, xnonce, 16);
        sb->have_xnonce = 1;
    }
    lw_put_be32(req_sid, sid);
    lwac_compute_rk0(sb->auto_psk, 32, req_sid, sb->ap_mac, sb->ac_mac, rk0);
    lwac_aes_ecb_enc16(rk0, sb->anonce, wire_anonce);
    memset(wtp_desc, 0, sizeof(wtp_desc));
    memcpy(wtp_desc + 4, sb->ap_ver, 8);

    resp[0] = LWAPP_CTRL_FLAGS; resp[1] = 0; resp[4] = 0; resp[5] = 0;
    resp[6] = LWAPP_MSG_JOIN_RESP; resp[7] = seq;
    memcpy(resp + 10, req_sid, 4);
    pos += put_el(resp + pos, LWAPP_EL_RESULT, rc0, 4);
    pos += put_el(resp + pos, LWAPP_EL_SESSION_ID, req_sid, 4);
    pos += put_el(resp + pos, LWAPP_EL_MGR_DATA_V4, (const uint8_t *)&app->tr.peer_ip_n, 4);
    pos += put_el(resp + pos, LWAPP_EL_ANONCE, wire_anonce, 16);
    pos += put_el(resp + pos, LWAPP_EL_WTP_DESC, wtp_desc, 16);
    if (lwac_append_psk_mic(resp, pos, sizeof(resp), rk0 + 16, &rlen) == 0) {
        lwac_log(2, "sb tx JOIN_RESP seq=%u len=%zu sid=%08x", seq, rlen, sid);
        sb_send_raw(app, resp, rlen);
    }
    if (!sb->keyed) {
        memcpy(sb->sid, req_sid, 4);
        sb->sid_u32 = sid;
        sb->state = LWAC_ST_JOIN_CFM;
    }
    if (!app->nb.online && app->nb.state == LWAC_ST_IDLE)
        lwac_nb_kick(&app->nb);
}

static void on_join_ack(struct lwac_app *app, const uint8_t *dg, size_t len, uint8_t seq, uint32_t sid)
{
    struct lwac_sb *sb = &app->sb;
    const uint8_t *el = dg + LWAC_CTRL_HDR_LEN;
    size_t elen = len - LWAC_CTRL_HDR_LEN, p = 0;
    uint8_t req_sid[4], wnonce[16], has_w = 0, resp[128];
    struct lwac_keys keys;
    size_t pos = LWAC_CTRL_HDR_LEN, rlen = 0;

    while (p + 3 <= elen) {
        uint8_t t = el[p];
        uint16_t l = lw_be16(el + p + 1);
        if (p + 3 + l > elen) break;
        if (t == LWAPP_EL_WNONCE && l == 16) {
            memcpy(wnonce, el + p + 3, 16);
            has_w = 1;
        }
        p += 3 + l;
    }
    if (!has_w || !sb->have_xnonce) return;
    lw_put_be32(req_sid, sid);
    if (lwac_derive_session_keys(sb->auto_psk, 32, req_sid, sb->ap_mac, sb->ac_mac,
                                 sb->anonce, sb->xnonce, wnonce, &keys) != 0)
        return;
    if (!lwac_verify_psk_mic(dg, len, keys.mic_key)) {
        lwac_log(1, "southbound JoinAck PSK-MIC mismatch");
        return;
    }
    memcpy(sb->sid, req_sid, 4);
    sb->sid_u32 = sid;
    sb->keys = keys;
    sb->keyed = 1;
    app->pending_cfg_resp = 0;
    sb->state = LWAC_ST_CONFIG;
    sb->offline_replayed = 0;
    sb->applied_cfg_valid = 0;
    memset(sb->applied_wlan_valid, 0, sizeof(sb->applied_wlan_valid));
    sb->pend_wlan_valid = 0;

    resp[0] = LWAPP_CTRL_FLAGS; resp[1] = 0; resp[4] = 0; resp[5] = 0;
    resp[6] = LWAPP_MSG_JOIN_CFM; resp[7] = seq;
    memcpy(resp + 10, sb->sid, 4);
    pos += put_el(resp + pos, LWAPP_EL_SESSION_ID, sb->sid, 4);
    if (lwac_append_psk_mic(resp, pos, sizeof(resp), keys.mic_key, &rlen) == 0)
        sb_send_raw(app, resp, rlen);
    lwac_log(2, "southbound JoinAck verified (sid=%08x)", sid);
}

void lwac_sb_handle_ctrl(struct lwac_app *app, const uint8_t *dg, size_t len)
{
    struct lwac_sb *sb = &app->sb;
    uint8_t msg_type, seq;
    uint16_t elen;
    uint32_t sid;
    const uint8_t *body;

    if (len < LWAC_CTRL_HDR_LEN || dg[0] != LWAPP_CTRL_FLAGS)
        return;
    msg_type = dg[6];
    seq = dg[7];
    elen = lw_be16(dg + 8);
    sid = lw_be32(dg + 10);
    if (LWAC_CTRL_HDR_LEN + elen > len)
        return;
    len = LWAC_CTRL_HDR_LEN + elen;
    body = dg + LWAC_CTRL_HDR_LEN;
    sb->last_rx_ms = lwac_mono_ms();
    if (msg_type != LWAPP_MSG_ECHO_REQ && msg_type != LWAPP_MSG_REMOTE_IPC)
        lwac_log(2, "sb rx type=0x%02x seq=%u elen=%u sid=%08x", msg_type, seq, elen, sid);

    if (msg_type == LWAPP_MSG_DISC_REQ) { on_disc_req(app, dg, len, seq, sid); return; }
    if (msg_type == LWAPP_MSG_JOIN_REQ) { on_join_req(app, dg, len, seq, sid); return; }
    if (msg_type == LWAPP_MSG_JOIN_ACK) { on_join_ack(app, dg, len, seq, sid); return; }

    /* Encrypted post-join messages */
    if (!sb->keyed || elen < LWAC_CCM_TAG_LEN)
        return;
    {
        size_t plen = elen - LWAC_CCM_TAG_LEN;
        uint8_t aad[8], *plain = malloc(plen ? plen : 1);
        uint8_t *full = NULL;
        size_t full_len = 0;
        int rc;
        if (!plain) return;
        memcpy(aad, dg + 6, 8);
        lw_put_be16(aad + 2, (uint16_t)plen);
        if (lwac_aes_ccm_decrypt(sb->keys.mic_key, sb->keys.ccm_nonce,
                                 aad, 8, body, elen, plain, LWAC_CCM_TAG_LEN) != 0) {
            free(plain);
            return;
        }
        rc = lwac_reasm_add(&sb->reasm, msg_type, seq, plain, plen, &full, &full_len);
        free(plain);
        if (rc != 1)
            return;

        if (msg_type == LWAPP_MSG_CFG_REQ) {
            if (full_len <= sizeof(sb->cfg_req)) {
                memcpy(sb->cfg_req, full, full_len);
                sb->cfg_req_len = full_len;
            }
            /* The AP repeats it every 4 s: the wait for the controller counts from the first */
            if (!app->pending_cfg_resp)
                app->sb_cfg_req_at_ms = lwac_mono_ms();
            app->pending_cfg_resp = 1;
            app->pending_cfg_seq = seq;
            if (app->nb.online || (app->nb.keyed && app->nb.state == LWAC_ST_CONFIG)) {
                lwac_nb_send_encrypted(app, LWAPP_MSG_CFG_REQ, app->nb.seq++, full, full_len);
            } else if (!app->nb.enabled) {
                lwac_sb_replay_offline_config(app);
            } else {
                lwac_nb_kick(&app->nb);
            }
        } else if (msg_type == LWAPP_MSG_ECHO_REQ) {
            sb->last_echo_ms = lwac_mono_ms();
            lwac_sb_send_encrypted(app, LWAPP_MSG_ECHO_RSP, seq, NULL, 0);
        } else if (msg_type == LWAPP_MSG_CHG_ST_REQ) {
            if (full_len <= sizeof(sb->chg_st_req)) {
                memcpy(sb->chg_st_req, full, full_len);
                sb->chg_st_req_len = full_len;
            }
            lwac_sb_send_encrypted(app, LWAPP_MSG_CHG_ST_RSP, seq, NULL, 0);
            lwac_store_change_state(app);
        } else if (msg_type == LWAPP_MSG_WTP_EVT_REQ) {
            /* Real ZD 10.5.1 sends no 0x0f WTP Event Response */
            lwac_store_report(app, msg_type, full, full_len, lwac_mono_ms());
        } else if (msg_type == LWAPP_MSG_CFG_UPD_RSP ||
                   msg_type == LWAPP_MSG_WLAN_RSP ||
                   msg_type == LWAPP_MSG_MOB_RSP ||
                   msg_type == LWAPP_MSG_CLI_LIM_RSP ||
                   msg_type == LWAPP_MSG_IMG_RSP ||
                   msg_type == LWAPP_MSG_RESET_RSP) {
            if (lwac_replay_answer(app, msg_type, seq)) {
                free(full);
                return;
            }
            if (msg_type == LWAPP_MSG_WLAN_RSP && sb->pend_wlan_valid && sb->pend_wlan_seq == seq) {
                size_t rp = 0;
                uint32_t rc_val = 0;
                while (rp + 3 <= full_len) {
                    uint8_t rt = full[rp];
                    uint16_t rl = lw_be16(full + rp + 1);
                    if (rp + 3 + rl > full_len) break;
                    if (rt == LWAPP_EL_RESULT && rl == 4) {
                        rc_val = lw_be32(full + rp + 3);
                        break;
                    }
                    rp += 3 + rl;
                }
                if (rc_val == 0)
                    lwac_sb_commit_applied_wlan(sb, sb->pend_wlan_radio, sb->pend_wlan_id, sb->pend_wlan_hash);
                sb->pend_wlan_valid = 0;
            }
            /* Preserve exact seq so upstream LwappAccessController correlates request/response */
            if (app->nb.online)
                lwac_nb_send_encrypted(app, msg_type, seq, full, full_len);
        } else if (msg_type == LWAPP_MSG_REMOTE_IPC) {
            lwac_store_report(app, msg_type, full, full_len, lwac_mono_ms());
        } else if (msg_type == LWAPP_MSG_IMG_REQ) {
            if (app->nb.online)
                lwac_nb_send_encrypted(app, msg_type, app->nb.seq++, full, full_len);
        }
        free(full);
    }
}

void lwac_sb_handle_data(struct lwac_app *app, const uint8_t *dg, size_t len)
{
    if (app->nb.online) {
        lwac_nb_send_data(app, dg, len);
        return;
    }
    lwac_sta_handle_data(app, dg, len);
}
