// SPDX-License-Identifier: MIT
/*
 * lwac_sta.c - Local station authenticator for offline mode (12222 data channel + 0x27 Mobile Configure).
 * Supports Open, WPA2-PSK (AKM 2 & 6), WPA3-SAE (AKM 8, H&P + H2E, PMF), WPA2/WPA3 transition, and DPSK,
 * emitting exact ZdWireProfile layouts for ZD 9.8.3 / 9.12.3 / 10.1.2 / 10.3.1 / 10.5.1 and Unleashed 200.15.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lwac.h"

static const uint8_t k_eapol_snap[8] = { 0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e };
static const uint8_t k_rate_table[12] = { 0x82, 0x84, 0x8b, 0x96, 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c };

/* ---- Gap layout transform matching ZdWireProfile.Insert ---- */

struct gap_op { int at; int count; }; /* count > 0 insert zeros, count < 0 cut -count bytes */

static size_t apply_gaps(const uint8_t *src, size_t src_len,
                         const struct gap_op *gaps, size_t ngaps,
                         uint8_t *dst)
{
    size_t from = 0, to = 0, i;
    for (i = 0; i < ngaps; i++) {
        size_t chunk = (size_t)gaps[i].at - from;
        memcpy(dst + to, src + from, chunk);
        to += chunk;
        if (gaps[i].count > 0) {
            memset(dst + to, 0, (size_t)gaps[i].count);
            to += (size_t)gaps[i].count;
            from = (size_t)gaps[i].at;
        } else {
            from = (size_t)gaps[i].at + (size_t)(-gaps[i].count);
        }
    }
    if (from < src_len) {
        memcpy(dst + to, src + from, src_len - from);
        to += src_len - from;
    }
    return to;
}

static size_t put_tlv(uint8_t *out, uint8_t type, const uint8_t *val, size_t len)
{
    out[0] = type;
    lw_put_be16(out + 1, (uint16_t)len);
    memcpy(out + 3, val, len);
    return 3 + len;
}

static uint32_t rate_mask(const uint8_t *rates, size_t n, uint8_t radio)
{
    uint32_t mask = 0;
    size_t i, start = radio == 0 ? 0 : 4;
    for (i = 0; i < n; i++) {
        uint8_t r = (uint8_t)(rates[i] & 0x7f);
        size_t j;
        for (j = start; j < 12; j++) {
            if ((k_rate_table[j] & 0x7f) == r)
                mask |= 1u << j;
        }
    }
    return mask;
}

static size_t build_rates_elem(uint32_t mask, uint8_t out[LWAC_MAX_RATES])
{
    uint8_t list[12];
    size_t cnt = 0, i, pos = 0, first;
    for (i = 0; i < 12; i++) {
        if (mask & (1u << i))
            list[cnt++] = k_rate_table[i];
    }
    first = cnt > 8 ? 8 : cnt;
    out[pos++] = 1;
    out[pos++] = (uint8_t)first;
    memcpy(out + pos, list, first);
    pos += first;
    if (cnt > 8) {
        out[pos++] = 50;
        out[pos++] = (uint8_t)(cnt - 8);
        memcpy(out + pos, list + 8, cnt - 8);
        pos += cnt - 8;
    }
    return pos;
}

/* ---- 0x27 Mobile Configure Request builders (matching ZdMobileElements.cs) ---- */

int lwac_build_add_mobile(enum lwac_profile prof, const struct lwac_wlan_auth *w,
                          const uint8_t sta_mac[6], uint16_t aid,
                          uint16_t cap, uint16_t listen_iv, uint8_t wmm_present, uint8_t qos_info,
                          const uint8_t *rates_elem, size_t rates_len,
                          const uint8_t *ht_elem, size_t ht_len,
                          const uint8_t *rsn_elem, size_t rsn_len,
                          const uint8_t *ft_elem, size_t ft_len,
                          uint8_t *out, size_t cap_out, size_t *out_len)
{
    static const struct gap_op g_add_1012[] = { { 0x50, -1 } };
    static const struct gap_op g_add_9x[]   = { { 0x4b, -6 } };
    static const struct gap_op g_sta_20015[] = { { 4 + 0x12, 25 } };
    static const struct gap_op g_sta_1012[]  = { { 4 + 0x12, -1 }, { 4 + 0x19, -1 } };
    static const struct gap_op g_sta_9x[]    = { { 4 + 0x0f, -4 }, { 4 + 0x19, -1 } };

    uint8_t add[94], add_p[94], vnd[512], vnd_p[512];
    size_t add_plen = 94, vnd_len, vnd_plen, pos = 0;
    uint32_t rmask = 0;
    uint16_t flags = (w->sec == LWAC_SEC_OPEN) ? (uint16_t)(0x0001 | 0x0044) : 0x0001;
    uint8_t rates_enc[LWAC_MAX_RATES];
    size_t re_len = 0, p;

    /* Extract raw rate bytes from element(s) if provided */
    p = 0;
    while (p + 2 <= rates_len) {
        uint8_t el = rates_elem[p + 1];
        if (p + 2 + el > rates_len) break;
        rmask |= rate_mask(rates_elem + p + 2, el, w->radio);
        p += 2 + el;
    }
    if (rmask)
        re_len = build_rates_elem(rmask, rates_enc);

    memset(add, 0, sizeof(add));
    add[0] = w->radio;
    lw_put_be16(add + 0x01, aid);
    memcpy(add + 0x03, sta_mac, 6);
    lw_put_be32(add + 0x09, 1); /* CipherNone */
    lw_put_be16(add + 0x35, cap);
    lw_put_be16(add + 0x37, w->wlan_id);
    add[0x39] = wmm_present ? 1 : 0;
    lw_put_be32(add + 0x3c, rmask);
    lw_put_be16(add + 0x40, w->vlan);
    lw_put_be16(add + 0x4b, w->idle_timeout);
    add[0x51] = 3; /* no role */

    if (prof == LWAC_PROF_ZD1012)
        add_plen = apply_gaps(add, 94, g_add_1012, 1, add_p);
    else if (prof == LWAC_PROF_ZD9123 || prof == LWAC_PROF_ZD983 || prof == LWAC_PROF_ZD983_EARLY)
        add_plen = apply_gaps(add, 94, g_add_9x, 1, add_p);
    else {
        memcpy(add_p, add, 94);
        add_plen = 94;
    }

    vnd_len = 4 + 0x1a + re_len + ht_len + rsn_len + ft_len;
    if (vnd_len + 32 > sizeof(vnd))
        return -1;
    memset(vnd, 0, vnd_len);
    lw_put_be32(vnd, 0x00168168u);
    lw_put_be16(vnd + 4 + 0x00, 6);
    vnd[4 + 0x02] = w->radio;
    lw_put_be16(vnd + 4 + 0x03, w->wlan_id);
    memcpy(vnd + 4 + 0x05, sta_mac, 6);
    lw_put_be16(vnd + 4 + 0x0b, listen_iv);
    lw_put_be16(vnd + 4 + 0x0d, flags);
    vnd[4 + 0x13] = wmm_present ? qos_info : 0;
    vnd[4 + 0x14] = (uint8_t)re_len;
    vnd[4 + 0x16] = (uint8_t)ht_len;
    vnd[4 + 0x17] = (uint8_t)rsn_len;
    vnd[4 + 0x18] = (uint8_t)ft_len;
    {
        uint8_t *tail = vnd + 4 + 0x1a;
        if (re_len) { memcpy(tail, rates_enc, re_len); tail += re_len; }
        if (ht_len) { memcpy(tail, ht_elem, ht_len); tail += ht_len; }
        if (rsn_len) { memcpy(tail, rsn_elem, rsn_len); tail += rsn_len; }
        if (ft_len) memcpy(tail, ft_elem, ft_len);
    }

    if (prof == LWAC_PROF_UL20015)
        vnd_plen = apply_gaps(vnd, vnd_len, g_sta_20015, 1, vnd_p);
    else if (prof == LWAC_PROF_ZD1012)
        vnd_plen = apply_gaps(vnd, vnd_len, g_sta_1012, 2, vnd_p);
    else if (prof == LWAC_PROF_ZD9123 || prof == LWAC_PROF_ZD983 || prof == LWAC_PROF_ZD983_EARLY)
        vnd_plen = apply_gaps(vnd, vnd_len, g_sta_9x, 2, vnd_p);
    else {
        memcpy(vnd_p, vnd, vnd_len);
        vnd_plen = vnd_len;
    }

    if (pos + 3 + add_plen + 3 + vnd_plen > cap_out)
        return -1;
    pos += put_tlv(out + pos, LWAPP_EL_ADD_MOBILE, add_p, add_plen);
    pos += put_tlv(out + pos, LWAPP_EL_VENDOR, vnd_p, vnd_plen);
    *out_len = pos;
    return 0;
}

int lwac_build_update_mobile_key(enum lwac_profile prof, const struct lwac_wlan_auth *w,
                                 const uint8_t sta_mac[6], const uint8_t tk[16],
                                 uint8_t *out, size_t cap_out, size_t *out_len)
{
    static const struct gap_op g_upd_1012[] = { { 0x3c, -1 } };
    static const struct gap_op g_upd_9123[] = { { 0x39, -4 } };
    static const struct gap_op g_upd_983[]  = { { 0x39, -4 }, { 0x40, -258 } };

    uint8_t u[322], up[322];
    size_t ulen = 322;
    memset(u, 0, sizeof(u));
    u[0] = w->radio;
    lw_put_be16(u + 0x01, w->wlan_id);
    memcpy(u + 0x03, sta_mac, 6);
    lw_put_be16(u + 0x09, 0x0001 | 0x0044 | 0x0010); /* base | authorized | key */
    lw_put_be16(u + 0x0b, w->vlan);
    lw_put_be32(u + 0x0d, 4); /* CCMP */
    memcpy(u + 0x11, tk, 16);
    lw_put_be16(u + 0x3d, w->idle_timeout);

    if (prof == LWAC_PROF_ZD1012)
        ulen = apply_gaps(u, 322, g_upd_1012, 1, up);
    else if (prof == LWAC_PROF_ZD9123)
        ulen = apply_gaps(u, 322, g_upd_9123, 1, up);
    else if (prof == LWAC_PROF_ZD983 || prof == LWAC_PROF_ZD983_EARLY)
        ulen = apply_gaps(u, 322, g_upd_983, 2, up);
    else {
        memcpy(up, u, 322);
        ulen = 322;
    }

    if (3 + ulen > cap_out)
        return -1;
    *out_len = put_tlv(out, LWAPP_EL_UPD_MOBILE, up, ulen);
    return 0;
}

int lwac_build_delete_mobile(const struct lwac_wlan_auth *w, const uint8_t sta_mac[6],
                             uint16_t aid, uint16_t reason,
                             uint8_t *out, size_t cap_out, size_t *out_len)
{
    uint8_t del[7], vnd[19];
    size_t pos = 0;
    if (3 + 7 + 3 + 19 > cap_out)
        return -1;
    del[0] = w->radio;
    memcpy(del + 1, sta_mac, 6);
    lw_put_be32(vnd, 0x00168168u);
    lw_put_be16(vnd + 4, 0x000b);
    vnd[6] = w->radio;
    lw_put_be16(vnd + 7, w->wlan_id);
    lw_put_be16(vnd + 9, reason);
    lw_put_be16(vnd + 11, aid);
    memcpy(vnd + 13, sta_mac, 6);
    pos += put_tlv(out + pos, LWAPP_EL_DEL_MOBILE, del, sizeof(del));
    pos += put_tlv(out + pos, LWAPP_EL_VENDOR, vnd, sizeof(vnd));
    *out_len = pos;
    return 0;
}

/* ---- Data channel 802.11 frame transmitters ---- */

static int send_mgmt_frame(struct lwac_app *app, uint8_t radio, uint16_t wlan_id,
                           uint8_t subtype, const uint8_t dst[6], const uint8_t bssid[6],
                           const uint8_t *body, size_t body_len)
{
    uint8_t dg[LWAC_DATA_HDR_LEN + 24 + 256];
    size_t flen = 24 + body_len;
    if (flen > sizeof(dg) - LWAC_DATA_HDR_LEN)
        return -1;
    dg[0] = (uint8_t)(radio << 3);
    dg[1] = 0;
    lw_put_be16(dg + 2, (uint16_t)flen);
    lw_put_be16(dg + 4, wlan_id);
    memset(dg + 6, 0, 24);
    dg[6] = (uint8_t)(subtype << 4);
    memcpy(dg + 6 + 4, dst, 6);
    memcpy(dg + 6 + 10, bssid, 6);
    memcpy(dg + 6 + 16, bssid, 6);
    memcpy(dg + 6 + 24, body, body_len);
    return app->test_sb_send
        ? app->test_sb_send(app->test_ctx, 1, dg, LWAC_DATA_HDR_LEN + flen)
        : lwac_transport_send(&app->tr, 1, dg, LWAC_DATA_HDR_LEN + flen);
}

static int send_eapol_frame(struct lwac_app *app, uint8_t radio, uint16_t wlan_id,
                            const uint8_t dst[6], const uint8_t bssid[6],
                            const uint8_t *eapol, size_t eapol_len)
{
    uint8_t dg[LWAC_DATA_HDR_LEN + 24 + 8 + 256];
    size_t flen = 24 + 8 + eapol_len;
    if (flen > sizeof(dg) - LWAC_DATA_HDR_LEN)
        return -1;
    dg[0] = (uint8_t)(radio << 3);
    dg[1] = 0;
    lw_put_be16(dg + 2, (uint16_t)flen);
    lw_put_be16(dg + 4, wlan_id);
    memset(dg + 6, 0, 24);
    dg[6] = 0x08; /* Data */
    dg[7] = 0x02; /* FromDS */
    memcpy(dg + 6 + 4, dst, 6);
    memcpy(dg + 6 + 10, bssid, 6);
    memcpy(dg + 6 + 16, bssid, 6);
    memcpy(dg + 6 + 24, k_eapol_snap, 8);
    memcpy(dg + 6 + 32, eapol, eapol_len);
    return app->test_sb_send
        ? app->test_sb_send(app->test_ctx, 1, dg, LWAC_DATA_HDR_LEN + flen)
        : lwac_transport_send(&app->tr, 1, dg, LWAC_DATA_HDR_LEN + flen);
}

/* ---- Station table helpers ---- */

static struct lwac_sta_entry *sta_find(struct lwac_app *app, const uint8_t mac[6])
{
    int i;
    for (i = 0; i < LWAC_MAX_STAS; i++) {
        if (app->stas[i].state != LWAC_STA_FREE && memcmp(app->stas[i].mac, mac, 6) == 0)
            return &app->stas[i];
    }
    return NULL;
}

static struct lwac_sta_entry *sta_alloc(struct lwac_app *app, const uint8_t mac[6])
{
    struct lwac_sta_entry *s = sta_find(app, mac);
    int i, oldest = 0;
    if (s)
        return s;
    for (i = 0; i < LWAC_MAX_STAS; i++) {
        if (app->stas[i].state == LWAC_STA_FREE) {
            s = &app->stas[i];
            memset(s, 0, sizeof(*s));
            memcpy(s->mac, mac, 6);
            return s;
        }
        if (app->stas[i].last_seen_ms < app->stas[oldest].last_seen_ms)
            oldest = i;
    }
    s = &app->stas[oldest];
    memset(s, 0, sizeof(*s));
    memcpy(s->mac, mac, 6);
    return s;
}

static uint16_t alloc_aid(struct lwac_app *app)
{
    app->next_aid++;
    if (app->next_aid == 0 || app->next_aid > 512)
        app->next_aid = 1;
    return app->next_aid;
}

void lwac_sta_clear(struct lwac_app *app)
{
    memset(app->stas, 0, sizeof(app->stas));
}

static enum lwac_profile active_profile(const struct lwac_app *app)
{
    if (app->auth.has_profile) return app->auth.profile;
    if (app->cache.valid) return app->cache.profile;
    return lwac_profile_from_ver(app->sb.ap_ver);
}

/* ---- EAPOL builders ---- */

static uint16_t eapol_ver(enum lwac_akm akm)
{
    if (akm == LWAC_AKM_SAE) return 0;
    if (akm == LWAC_AKM_PSK_SHA256) return 3;
    return 2;
}

static size_t eapol_start(uint8_t *m, uint16_t info, uint64_t replay,
                          const uint8_t anonce[32], size_t data_len)
{
    size_t total = 99 + data_len;
    memset(m, 0, total);
    m[0] = 1; /* 802.1X-2001 */
    m[1] = 3; /* EAPOL-Key */
    lw_put_be16(m + 2, (uint16_t)(total - 4));
    m[4] = 2; /* RSN key descriptor */
    lw_put_be16(m + 5, info);
    lw_put_be16(m + 7, 16);
    lw_put_be64(m + 9, replay);
    memcpy(m + 17, anonce, 32);
    lw_put_be16(m + 97, (uint16_t)data_len);
    return total;
}

static size_t build_m1(struct lwac_sta_entry *s, uint8_t out[160])
{
    uint16_t info = (uint16_t)(0x0088 | eapol_ver(s->akm));
    if (s->akm == LWAC_AKM_SAE && s->have_sae_pmk) {
        size_t len = eapol_start(out, info, ++s->replay, s->anonce, 22);
        uint8_t kde[22] = { 0xdd, 0x14, 0x00, 0x0f, 0xac, 0x04 };
        memcpy(kde + 6, s->sae_pmkid, 16);
        memcpy(out + 99, kde, 22);
        return len;
    }
    return eapol_start(out, info, ++s->replay, s->anonce, 0);
}

static size_t build_m3(struct lwac_sta_entry *s, const struct lwac_wlan_auth *w, uint8_t out[256])
{
    uint8_t kd[192], wrapped[200], mic[16];
    size_t kd_len = 0, wlen, len;
    uint16_t info = (uint16_t)(0x13c8 | eapol_ver(s->akm));
    if (w->rsn_len > 0 && w->rsn_len <= sizeof(kd) - 64) {
        memcpy(kd, w->rsn, w->rsn_len);
        kd_len += w->rsn_len;
    }
    /* GTK KDE */
    kd[kd_len++] = 0xdd; kd[kd_len++] = 0x16;
    kd[kd_len++] = 0x00; kd[kd_len++] = 0x0f; kd[kd_len++] = 0xac; kd[kd_len++] = 0x01;
    kd[kd_len++] = w->gtk_id; kd[kd_len++] = 0;
    memcpy(kd + kd_len, w->gtk, 16);
    kd_len += 16;
    /* IGTK KDE when PMF negotiated */
    if (s->pmf && w->has_igtk) {
        kd[kd_len++] = 0xdd; kd[kd_len++] = 0x1c;
        kd[kd_len++] = 0x00; kd[kd_len++] = 0x0f; kd[kd_len++] = 0xac; kd[kd_len++] = 0x09;
        kd[kd_len++] = w->igtk_id;
        memset(kd + kd_len, 0, 7);
        kd_len += 7;
        memcpy(kd + kd_len, w->igtk, 16);
        kd_len += 16;
    }
    if (kd_len % 8 != 0) {
        kd[kd_len++] = 0xdd;
        while (kd_len % 8 != 0)
            kd[kd_len++] = 0;
    }
    wlen = kd_len + 8;
    if (lwac_aes_key_wrap(s->kek, kd, kd_len, wrapped) != 0)
        return 0;
    len = eapol_start(out, info, ++s->replay, s->anonce, wlen);
    if (!s->m3_from)
        s->m3_from = s->replay;
    memcpy(out + 99, wrapped, wlen);
    lwac_wpa_eapol_mic(s->akm, s->kck, out, len, mic);
    memcpy(out + 81, mic, 16);
    return len;
}

/* ---- Parse RSN AKM from Assoc Req RSN IE ---- */

static int parse_rsn_akm(const uint8_t *rsn, size_t len, enum lwac_akm *akm_out, uint8_t *pmf_out)
{
    size_t p = 4; /* id(1) len(1) ver(2) */
    uint16_t pc, ac;
    if (len < 12 || rsn[0] != 48)
        return -1;
    p += 4; /* group cipher */
    if (p + 2 > len) return -1;
    pc = lw_le16(rsn + p); p += 2 + (size_t)pc * 4;
    if (p + 2 > len) return -1;
    ac = lw_le16(rsn + p); p += 2;
    if (ac < 1 || p + 4 > len) return -1;
    if (rsn[p] == 0x00 && rsn[p + 1] == 0x0f && rsn[p + 2] == 0xac) {
        if (rsn[p + 3] == 8) *akm_out = LWAC_AKM_SAE;
        else if (rsn[p + 3] == 6) *akm_out = LWAC_AKM_PSK_SHA256;
        else *akm_out = LWAC_AKM_PSK;
    } else {
        *akm_out = LWAC_AKM_PSK;
    }
    p += (size_t)ac * 4;
    *pmf_out = 0;
    if (p + 2 <= len) {
        uint16_t rsn_cap = lw_le16(rsn + p);
        if (rsn_cap & 0x00c0) *pmf_out = 1;
    }
    return 0;
}

/* ---- SAE Auth handling (Commit / Confirm) ---- */

static void handle_sae_auth(struct lwac_app *app, struct lwac_wlan_auth *w,
                            const uint8_t sta_mac[6], const uint8_t *body, size_t body_len)
{
    uint16_t seq, status, group;
    struct lwac_sta_entry *s;
    uint8_t reply[128];
    if (w->sec != LWAC_SEC_SAE && w->sec != LWAC_SEC_PSK_SAE)
        return;
    if (body_len < 6)
        return;
    seq = lw_le16(body + 2);
    status = lw_le16(body + 4);

    if (seq == 1) { /* SAE Commit */
        uint8_t h2e = (status == 126) ? 1 : 0;
        uint8_t mask[32], k[32];
        if (body_len < 8 + 32 + 64)
            return;
        group = lw_le16(body + 6);
        if (group != 19) {
            /* Reject unsupported group with status 77 */
            lw_put_le16(reply, 3);
            lw_put_le16(reply + 2, 1);
            lw_put_le16(reply + 4, 77);
            lw_put_le16(reply + 6, 19);
            send_mgmt_frame(app, w->radio, w->wlan_id, 11, sta_mac, w->bssid, reply, 8);
            return;
        }
        if (!lwac_sae_is_valid_scalar(body + 8) || !lwac_sae_is_valid_element(body + 40))
            return;
        s = sta_alloc(app, sta_mac);
        memcpy(s->bssid, w->bssid, 6);
        s->radio = w->radio;
        s->wlan_id = w->wlan_id;
        s->h2e = h2e;
        s->last_seen_ms = lwac_mono_ms();
        memcpy(s->sae_peer_scalar, body + 8, 32);
        memcpy(s->sae_peer_elem, body + 40, 64);

        if (h2e && w->has_pt) {
            if (lwac_sae_pwe_from_pt(w->pt, w->bssid, sta_mac, s->sae_pwe) != 0)
                return;
        } else if (w->pass_len > 0) {
            if (lwac_sae_hunt_and_peck(w->bssid, sta_mac, (const uint8_t *)w->pass, w->pass_len, s->sae_pwe) != 0)
                return;
        } else {
            return;
        }
        do {
            if (lwac_sae_rand_scalar(s->sae_rand) != 0 || lwac_sae_rand_scalar(mask) != 0)
                return;
        } while (lwac_sae_commit(s->sae_pwe, s->sae_rand, mask, s->sae_scalar, s->sae_elem) != 0);

        if (lwac_sae_shared_secret(s->sae_pwe, s->sae_rand, s->sae_peer_scalar, s->sae_peer_elem, k) != 0)
            return;
        if (lwac_sae_derive_keys(k, s->sae_scalar, s->sae_peer_scalar, NULL, 0,
                                 s->sae_kck, s->sae_pmk, s->sae_pmkid) != 0)
            return;
        s->have_sae_pmk = 1;
        s->sae_send_confirm = 0;
        s->state = LWAC_STA_SAE_COMMITTED;

        lw_put_le16(reply, 3);
        lw_put_le16(reply + 2, 1);
        lw_put_le16(reply + 4, h2e ? 126 : 0);
        lw_put_le16(reply + 6, 19);
        memcpy(reply + 8, s->sae_scalar, 32);
        memcpy(reply + 40, s->sae_elem, 64);
        send_mgmt_frame(app, w->radio, w->wlan_id, 11, sta_mac, w->bssid, reply, 104);
        lwac_log(2, "offline SAE commit sent (h2e=%u) wlan=%u", h2e, w->wlan_id);
    } else if (seq == 2) { /* SAE Confirm */
        uint8_t expect[32], own_cfm[32];
        uint16_t peer_sc;
        s = sta_find(app, sta_mac);
        if (!s || s->state != LWAC_STA_SAE_COMMITTED || body_len < 8 + 32)
            return;
        peer_sc = lw_le16(body + 6);
        lwac_sae_confirm(s->sae_kck, peer_sc, s->sae_peer_scalar, s->sae_peer_elem,
                         s->sae_scalar, s->sae_elem, expect);
        if (memcmp(expect, body + 8, 32) != 0) {
            lwac_log(2, "offline SAE confirm mismatch wlan=%u", w->wlan_id);
            return;
        }
        lwac_sae_confirm(s->sae_kck, s->sae_send_confirm, s->sae_scalar, s->sae_elem,
                         s->sae_peer_scalar, s->sae_peer_elem, own_cfm);
        lw_put_le16(reply, 3);
        lw_put_le16(reply + 2, 2);
        lw_put_le16(reply + 4, 0);
        lw_put_le16(reply + 6, s->sae_send_confirm);
        memcpy(reply + 8, own_cfm, 32);
        send_mgmt_frame(app, w->radio, w->wlan_id, 11, sta_mac, w->bssid, reply, 40);
        s->sae_send_confirm++;
        lwac_log(2, "offline SAE confirm OK wlan=%u", w->wlan_id);
    }
}

/* ---- Assoc / Reassoc / Disassoc / Deauth / EAPOL ---- */

static void handle_assoc(struct lwac_app *app, struct lwac_wlan_auth *w,
                         const uint8_t sta_mac[6], const uint8_t *body, size_t body_len, int reassoc)
{
    size_t ie_off = reassoc ? 10 : 4, p;
    uint16_t cap, listen_iv;
    uint8_t rates[LWAC_MAX_RATES], ht[LWAC_MAX_HT_CAP], rsn[LWAC_MAX_RSN], ft[LWAC_MAX_FT];
    size_t rates_len = 0, ht_len = 0, rsn_len = 0, ft_len = 0;
    uint8_t wmm = 0, qos = 0, pmf = 0;
    struct lwac_sta_entry *s;
    uint8_t mob[768];
    size_t mob_len = 0;
    enum lwac_akm akm = LWAC_AKM_OPEN;

    if (body_len < ie_off)
        return;
    cap = lw_le16(body);
    listen_iv = lw_le16(body + 2);
    p = ie_off;
    while (p + 2 <= body_len) {
        uint8_t id = body[p], el = body[p + 1];
        if (p + 2 + el > body_len) break;
        if ((id == 1 || id == 50) && rates_len + 2 + el <= sizeof(rates)) {
            memcpy(rates + rates_len, body + p, 2 + el);
            rates_len += 2 + el;
        } else if (id == 45 && 2 + el <= sizeof(ht)) {
            memcpy(ht, body + p, 2 + el);
            ht_len = 2 + el;
        } else if (id == 48 && 2 + el <= sizeof(rsn)) {
            memcpy(rsn, body + p, 2 + el);
            rsn_len = 2 + el;
        } else if ((id == 54 || id == 55) && ft_len + 2 + el <= sizeof(ft)) {
            memcpy(ft + ft_len, body + p, 2 + el);
            ft_len += 2 + el;
        } else if (id == 221 && el >= 7 && body[p + 2] == 0x00 && body[p + 3] == 0x50 &&
                   body[p + 4] == 0xf2 && body[p + 5] == 0x02) {
            wmm = 1;
            qos = body[p + 8];
        }
        p += 2 + el;
    }

    s = sta_alloc(app, sta_mac);
    s->radio = w->radio;
    s->wlan_id = w->wlan_id;
    s->vlan = w->vlan;
    memcpy(s->bssid, w->bssid, 6);
    if (!s->aid) s->aid = alloc_aid(app);
    s->last_seen_ms = lwac_mono_ms();
    s->sta_rsn_len = (uint8_t)rsn_len;
    if (rsn_len) memcpy(s->sta_rsn, rsn, rsn_len);

    if (w->sec != LWAC_SEC_OPEN) {
        if (rsn_len == 0 || parse_rsn_akm(rsn, rsn_len, &akm, &pmf) != 0)
            return;
        s->akm = akm;
        s->pmf = (w->pmf == 2 || (w->pmf == 1 && pmf)) ? 1 : 0;
        if (akm == LWAC_AKM_SAE) {
            if (!s->have_sae_pmk) return;
            memcpy(s->pmk, s->sae_pmk, 32);
        } else if (w->has_pmk) {
            memcpy(s->pmk, w->pmk, 32);
        } else if (w->sec != LWAC_SEC_DPSK) {
            return;
        }
    } else {
        s->akm = LWAC_AKM_OPEN;
    }

    if (lwac_build_add_mobile(active_profile(app), w, sta_mac, s->aid, cap, listen_iv,
                              wmm, qos, rates, rates_len, ht, ht_len, rsn, rsn_len, ft, ft_len,
                              mob, sizeof(mob), &mob_len) == 0) {
        lwac_sb_send_mob_req(app, mob, mob_len);
    }

    if (w->sec == LWAC_SEC_OPEN) {
        s->state = LWAC_STA_JOINED;
        lwac_log(2, "offline OPEN client joined wlan=%u aid=%u", w->wlan_id, s->aid);
        return;
    }

    /* Start WPA2/WPA3 4-way handshake */
    lwac_rand(s->anonce, 32);
    s->replay = 0;
    s->m3_from = 0;
    s->retries = 0;
    memset(s->kck, 0, 16);
    s->last_m1_len = build_m1(s, s->last_m1);
    s->state = LWAC_STA_M1_SENT;
    s->next_retry_ms = lwac_mono_ms() + 1000;
    send_eapol_frame(app, w->radio, w->wlan_id, sta_mac, w->bssid, s->last_m1, s->last_m1_len);
}

static int try_dpsk_m2(struct lwac_sta_entry *s, const struct lwac_wlan_auth *w,
                       const uint8_t *eapol, size_t len, const uint8_t snonce[32])
{
    uint8_t i, kck[16], kek[16], tk[16], mic[16];
    for (i = 0; i < w->dpsk_count; i++) {
        if (w->dpsk[i].has_mac && memcmp(w->dpsk[i].mac, s->mac, 6) != 0)
            continue;
        lwac_wpa_ptk(s->akm, w->dpsk[i].pmk, w->bssid, s->mac, s->anonce, snonce, kck, kek, tk);
        if (lwac_wpa_eapol_mic(s->akm, kck, eapol, len, mic) == 0 &&
            memcmp(mic, eapol + 81, 16) == 0) {
            memcpy(s->pmk, w->dpsk[i].pmk, 32);
            memcpy(s->kck, kck, 16);
            memcpy(s->kek, kek, 16);
            memcpy(s->tk, tk, 16);
            if (w->dpsk[i].vlan)
                s->vlan = w->dpsk[i].vlan;
            return 0;
        }
    }
    return -1;
}

static void handle_eapol(struct lwac_app *app, struct lwac_wlan_auth *w,
                         const uint8_t sta_mac[6], const uint8_t *eapol, size_t len)
{
    struct lwac_sta_entry *s = sta_find(app, sta_mac);
    uint16_t elen, info, ver, dlen;
    uint64_t replay;
    uint8_t mic[16];

    if (!s || len < 99 || eapol[1] != 3 || eapol[4] != 2)
        return;
    elen = (uint16_t)(4 + lw_be16(eapol + 2));
    if (elen < 99 || elen > len)
        return;
    dlen = lw_be16(eapol + 97);
    if ((size_t)99 + dlen > elen)
        return;
    info = lw_be16(eapol + 5);
    replay = lw_be64(eapol + 9);
    ver = eapol_ver(s->akm);
    if (replay == 0 || replay > s->replay)
        return;
    s->last_seen_ms = lwac_mono_ms();

    if (s->state == LWAC_STA_M1_SENT) {
        int ok = 0;
        if (info != (0x0108 | ver))
            return;
        if (w->sec == LWAC_SEC_DPSK && w->dpsk_count > 0) {
            ok = (try_dpsk_m2(s, w, eapol, elen, eapol + 17) == 0);
        } else {
            lwac_wpa_ptk(s->akm, s->pmk, w->bssid, s->mac, s->anonce, eapol + 17,
                         s->kck, s->kek, s->tk);
            if (lwac_wpa_eapol_mic(s->akm, s->kck, eapol, elen, mic) == 0 &&
                memcmp(mic, eapol + 81, 16) == 0)
                ok = 1;
        }
        if (!ok) {
            lwac_log(2, "offline EAPOL M2 wrong key wlan=%u", w->wlan_id);
            return;
        }
        if (s->sta_rsn_len && (dlen < s->sta_rsn_len || memcmp(eapol + 99, s->sta_rsn, s->sta_rsn_len) != 0))
            return;
        s->last_m3_len = build_m3(s, w, s->last_m3);
        if (!s->last_m3_len)
            return;
        s->state = LWAC_STA_M3_SENT;
        s->retries = 0;
        s->next_retry_ms = lwac_mono_ms() + 1000;
        send_eapol_frame(app, w->radio, w->wlan_id, sta_mac, w->bssid, s->last_m3, s->last_m3_len);
    } else if (s->state == LWAC_STA_M3_SENT) {
        struct lwac_wlan_auth tmp = *w;
        uint8_t mob[360];
        size_t mob_len = 0;
        if (info != (0x0308 | ver) || !s->m3_from || replay < s->m3_from)
            return;
        if (lwac_wpa_eapol_mic(s->akm, s->kck, eapol, elen, mic) != 0 ||
            memcmp(mic, eapol + 81, 16) != 0)
            return;
        s->state = LWAC_STA_JOINED;
        if (s->vlan)
            tmp.vlan = s->vlan;
        if (lwac_build_update_mobile_key(active_profile(app), &tmp, sta_mac, s->tk,
                                         mob, sizeof(mob), &mob_len) == 0) {
            lwac_sb_send_mob_req(app, mob, mob_len);
        }
        lwac_log(2, "offline 4-way OK wlan=%u akm=%d aid=%u", w->wlan_id, (int)s->akm, s->aid);
    }
}

void lwac_sta_handle_data(struct lwac_app *app, const uint8_t *dg, size_t len)
{
    uint8_t flags, radio, type, subtype;
    uint16_t flen, status, wlan_id;
    const uint8_t *mac;
    struct lwac_wlan_auth *w;

    if (len < LWAC_DATA_HDR_LEN)
        return;
    flags = dg[0];
    radio = (uint8_t)((flags >> 3) & 7);
    if ((flags & 0xc0) != 0 || radio > 1)
        return;
    if ((flags & 0x07) != 0 || dg[1] != 0)
        return;
    flen = lw_be16(dg + 2);
    status = lw_be16(dg + 4);
    if ((status & 0x1000) != 0 || (status & 0x2000) == 0)
        return;
    if (flen < 24 || (size_t)LWAC_DATA_HDR_LEN + flen > len)
        return;
    wlan_id = (uint16_t)(status & 0x0fff);
    mac = dg + LWAC_DATA_HDR_LEN;
    w = lwac_auth_find_bssid(&app->auth, mac + 4);
    if (!w)
        w = lwac_auth_find_id(&app->auth, radio, wlan_id);
    if (!w)
        return;

    type = (uint8_t)((mac[0] >> 2) & 3);
    subtype = (uint8_t)(mac[0] >> 4);
    if (type == 0) {
        const uint8_t *body = mac + 24;
        size_t blen = (size_t)flen - 24;
        if (subtype == 11 && blen >= 2 && lw_le16(body) == 3)
            handle_sae_auth(app, w, mac + 10, body, blen);
        else if (subtype == 0)
            handle_assoc(app, w, mac + 10, body, blen, 0);
        else if (subtype == 2)
            handle_assoc(app, w, mac + 10, body, blen, 1);
        else if (subtype == 10 || subtype == 12) {
            struct lwac_sta_entry *s = sta_find(app, mac + 10);
            if (s) {
                uint8_t mob[64];
                size_t mob_len = 0;
                if (lwac_build_delete_mobile(w, s->mac, s->aid, 8, mob, sizeof(mob), &mob_len) == 0)
                    lwac_sb_send_mob_req(app, mob, mob_len);
                memset(s, 0, sizeof(*s));
            }
        }
    } else if (type == 2 && (subtype & 4) == 0) {
        size_t pay = 24 + ((subtype & 8) ? 4 : 0);
        if (flen >= pay + 8 && memcmp(mac + pay, k_eapol_snap, 8) == 0)
            handle_eapol(app, w, mac + 10, mac + pay + 8, (size_t)flen - pay - 8);
    }
}

void lwac_sta_tick(struct lwac_app *app, int64_t now_ms)
{
    int i;
    for (i = 0; i < LWAC_MAX_STAS; i++) {
        struct lwac_sta_entry *s = &app->stas[i];
        struct lwac_wlan_auth *w;
        if (s->state != LWAC_STA_M1_SENT && s->state != LWAC_STA_M3_SENT)
            continue;
        if (now_ms < s->next_retry_ms)
            continue;
        w = lwac_auth_find_id(&app->auth, s->radio, s->wlan_id);
        if (!w || s->retries >= 3) {
            if (w) {
                uint8_t mob[64];
                size_t mob_len = 0;
                if (lwac_build_delete_mobile(w, s->mac, s->aid, 15, mob, sizeof(mob), &mob_len) == 0)
                    lwac_sb_send_mob_req(app, mob, mob_len);
            }
            memset(s, 0, sizeof(*s));
            continue;
        }
        s->retries++;
        s->next_retry_ms = now_ms + 1000;
        if (s->state == LWAC_STA_M1_SENT) {
            s->last_m1_len = build_m1(s, s->last_m1);
            send_eapol_frame(app, w->radio, w->wlan_id, s->mac, w->bssid, s->last_m1, s->last_m1_len);
        } else {
            s->last_m3_len = build_m3(s, w, s->last_m3);
            if (s->last_m3_len)
                send_eapol_frame(app, w->radio, w->wlan_id, s->mac, w->bssid, s->last_m3, s->last_m3_len);
        }
    }
}
