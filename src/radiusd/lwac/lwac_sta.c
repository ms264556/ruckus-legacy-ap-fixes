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
    /* 0x0008: the AP keeps a guest from everything but its portal; 0x0004 and 0x0040: authorized */
    uint16_t flags = w->sec == LWAC_SEC_OPEN ? (w->guest ? 0x000d : 0x0045) : (w->guest ? 0x0009 : 0x0001);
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
    /* 10.1.2 and 10.3.1 send a client its traffic in the clear until its key is there (ZdWireProfile.SendsBeforeKey) */
    lw_put_be16(add + 0x40, w->sec != LWAC_SEC_OPEN && w->before_key_vlan ? w->before_key_vlan : w->vlan);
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

/* tk NULL: no key, only the restriction of a guest */
int lwac_build_update_mobile_key(enum lwac_profile prof, const struct lwac_wlan_auth *w,
                                 const uint8_t sta_mac[6], const uint8_t tk[16],
                                 uint32_t up_kbps, uint32_t down_kbps,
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
    lw_put_be16(u + 0x09, (uint16_t)((w->guest || !tk ? 0x000d : 0x0045) | (tk ? 0x0010 : 0))); /* restricted or authorized, with a key */
    if (tk) {
        lw_put_be16(u + 0x0b, w->vlan);
        lw_put_be32(u + 0x0d, 4); /* CCMP */
        memcpy(u + 0x11, tk, 16);
    }
    lw_put_be32(u + 0x31, up_kbps);
    lw_put_be32(u + 0x35, down_kbps);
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

int lwac_build_restriction(enum lwac_profile prof, const struct lwac_wlan_auth *w, const uint8_t sta_mac[6],
                           uint8_t *out, size_t cap_out, size_t *out_len)
{
    return lwac_build_update_mobile_key(prof, w, sta_mac, NULL, 0, 0, out, cap_out, out_len);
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

int lwac_send_eapol(struct lwac_app *app, uint8_t radio, uint16_t wlan_id,
                    const uint8_t dst[6], const uint8_t bssid[6],
                    const uint8_t *eapol, size_t eapol_len)
{
    uint8_t dg[LWAC_DATA_HDR_LEN + 24 + 8 + LWAC_MAX_EAP_PKT];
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

static void entry_clear(struct lwac_sta_entry *s)
{
    lwac_eap_free(s);
    memset(s, 0, sizeof(*s));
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
    /* Forgotten here, but still connected: its association id stays taken */
    if (s->state == LWAC_STA_JOINED && s->aid >= 1 && s->aid <= LWAC_MAX_AID) {
        memcpy(app->aids[s->aid].mac, s->mac, 6);
        app->aids[s->aid].radio = s->radio;
    }
    entry_clear(s);
    memcpy(s->mac, mac, 6);
    return s;
}

static uint16_t alloc_aid(struct lwac_app *app)
{
    static const uint8_t none[6] = {0};
    int tries, i;
    for (tries = 0; tries < LWAC_MAX_AID; tries++) {
        int taken;
        app->next_aid++;
        if (app->next_aid == 0 || app->next_aid > LWAC_MAX_AID)
            app->next_aid = 1;
        taken = memcmp(app->aids[app->next_aid].mac, none, 6) != 0;
        for (i = 0; !taken && i < LWAC_MAX_STAS; i++)
            taken = app->stas[i].state != LWAC_STA_FREE && app->stas[i].aid == app->next_aid;
        if (!taken)
            break;
    }
    return app->next_aid;
}

/* A Mobile Configure Request of the controller on its way to the AP: who has which association id */
void lwac_sta_note_mobile(struct lwac_app *app, const uint8_t *payload, size_t len)
{
    size_t p = 0;
    int i;
    while (p + 3 <= len) {
        uint8_t t = payload[p];
        uint16_t l = lw_be16(payload + p + 1);
        const uint8_t *v = payload + p + 3;
        if (p + 3 + l > len)
            break;
        if ((t == LWAPP_EL_ADD_MOBILE && l >= 9) || (t == LWAPP_EL_DEL_MOBILE && l >= 7)) {
            const uint8_t *mac = v + (t == LWAPP_EL_ADD_MOBILE ? 3 : 1);
            struct lwac_sta_entry *s = sta_find(app, mac);
            for (i = 1; i <= LWAC_MAX_AID; i++)
                if (memcmp(app->aids[i].mac, mac, 6) == 0)
                    memset(&app->aids[i], 0, sizeof(app->aids[i]));
            if (t == LWAPP_EL_ADD_MOBILE) {
                uint16_t aid = lw_be16(v + 1);
                if (aid >= 1 && aid <= LWAC_MAX_AID) {
                    memcpy(app->aids[aid].mac, mac, 6);
                    app->aids[aid].radio = v[0];
                }
            }
            /* The controller has the client now */
            if (s)
                entry_clear(s);
        }
        p += 3 + l;
    }
}

/* A client signs in or leaves offline: the id it had from the controller is free */
static void aid_release(struct lwac_app *app, const uint8_t mac[6])
{
    int i;
    for (i = 1; i <= LWAC_MAX_AID; i++)
        if (memcmp(app->aids[i].mac, mac, 6) == 0)
            memset(&app->aids[i], 0, sizeof(app->aids[i]));
}

void lwac_sta_clear(struct lwac_app *app)
{
    int i;
    for (i = 0; i < LWAC_MAX_STAS; i++)
        entry_clear(&app->stas[i]);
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
    if (akm == LWAC_AKM_SAE || akm == LWAC_AKM_FT_SAE) return 0;
    if (akm == LWAC_AKM_PSK_SHA256 || akm == LWAC_AKM_FT_PSK) return 3;
    return 2;
}

static int is_ft(enum lwac_akm akm) { return akm == LWAC_AKM_FT_PSK || akm == LWAC_AKM_FT_SAE || akm == LWAC_AKM_FT_DOT1X; }

/* The FT element of the Association Response and of message 3: both key holder ids, no nonces, no MIC */
static void build_fte(const uint8_t kh[6], uint8_t out[LWAC_FTE_LEN])
{
    memset(out, 0, LWAC_FTE_LEN);
    out[0] = 55; out[1] = LWAC_FTE_LEN - 2;
    out[84] = 1; out[85] = 6; memcpy(out + 86, kh, 6);
    out[92] = 3; out[93] = 6; memcpy(out + 94, kh, 6);
}

/* An RSN element with one PMKID, which comes after the capabilities. 0 when the element is not one. */
static size_t rsn_with_pmkid(const uint8_t *rsn, size_t len, const uint8_t pmkid[16], uint8_t *out, size_t cap)
{
    size_t p = 8, rest;
    int list;
    if (len < 10 || rsn[0] != 48 || (size_t)rsn[1] + 2 != len) return 0;
    for (list = 0; list < 2; list++) {
        if (p + 2 > len) return 0;
        p += 2 + 4 * (size_t)lw_le16(rsn + p);
    }
    p += 2;
    if (p > len) return 0;
    rest = p;
    if (rest + 2 <= len) rest += 2 + 16 * (size_t)lw_le16(rsn + rest);
    if (rest > len || p + 18 + (len - rest) > cap) return 0;
    memcpy(out, rsn, p);
    out[p] = 1; out[p + 1] = 0;
    memcpy(out + p + 2, pmkid, 16);
    memcpy(out + p + 18, rsn + rest, len - rest);
    out[1] = (uint8_t)(p + 18 + (len - rest) - 2);
    return p + 18 + (len - rest);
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

static size_t build_m3(struct lwac_sta_entry *s, const struct lwac_wlan_auth *w, const uint8_t kh[6], uint8_t out[LWAC_MAX_EAPOL])
{
    uint8_t kd[320], wrapped[328], mic[16];
    size_t kd_len = 0, wlen, len;
    uint16_t info = (uint16_t)(0x13c8 | eapol_ver(s->akm));
    uint8_t gtk_id = w->gtk_id;
    uint16_t i;
    const uint8_t *gtk = w->gtk;
    if (is_ft(s->akm)) {
        kd_len = rsn_with_pmkid(w->rsn, w->rsn_len, s->ft_r1_name, kd, 96);
        if (!kd_len)
            return 0;
        kd[kd_len++] = 54; kd[kd_len++] = 3;
        kd[kd_len++] = w->mdid[0]; kd[kd_len++] = w->mdid[1]; kd[kd_len++] = 0;
    } else if (w->rsn_len > 0 && w->rsn_len <= sizeof(kd) - 64) {
        memcpy(kd, w->rsn, w->rsn_len);
        kd_len += w->rsn_len;
    }
    /* GTK KDE */
    kd[kd_len++] = 0xdd; kd[kd_len++] = 0x16;
    kd[kd_len++] = 0x00; kd[kd_len++] = 0x0f; kd[kd_len++] = 0xac; kd[kd_len++] = 0x01;
    /* Where clients have VLANs of their own, each VLAN's broadcasts are encrypted with that VLAN's key */
    for (i = 0; i < w->vgtk_count; i++)
        if (w->vgtk[i].vlan == s->vlan) {
            gtk_id = w->vgtk[i].gtk_id;
            gtk = w->vgtk[i].gtk;
        }
    kd[kd_len++] = gtk_id; kd[kd_len++] = 0;
    memcpy(kd + kd_len, gtk, 16);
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
    if (is_ft(s->akm)) {
        /* The reassociation deadline (1000 time units) and the key lifetime (12 h) follow the FT element */
        static const uint8_t tie[14] = { 56, 5, 1, 0xe8, 0x03, 0, 0, 56, 5, 2, 0xc0, 0xa8, 0, 0 };
        build_fte(kh, kd + kd_len);
        kd_len += LWAC_FTE_LEN;
        memcpy(kd + kd_len, tie, sizeof(tie));
        kd_len += sizeof(tie);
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
        else if (rsn[p + 3] == 9) *akm_out = LWAC_AKM_FT_SAE;
        else if (rsn[p + 3] == 4) *akm_out = LWAC_AKM_FT_PSK;
        else if (rsn[p + 3] == 6) *akm_out = LWAC_AKM_PSK_SHA256;
        else if (rsn[p + 3] == 1) *akm_out = LWAC_AKM_DOT1X;
        else if (rsn[p + 3] == 3) *akm_out = LWAC_AKM_FT_DOT1X;
        else if (rsn[p + 3] == 5) *akm_out = LWAC_AKM_DOT1X_SHA256;
        else if (rsn[p + 3] == 2) *akm_out = LWAC_AKM_PSK;
        else *akm_out = LWAC_AKM_OPEN; /* none that we have */
    } else {
        *akm_out = LWAC_AKM_OPEN;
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
    if (body_len < 6 || !lwac_auth_admits(&app->auth, w, sta_mac)) /* its association is refused */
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
        s->sae_fresh = 0;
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
        s->sae_fresh = 1;
        s->sae_send_confirm++;
        lwac_log(2, "offline SAE confirm OK wlan=%u", w->wlan_id);
    }
}

/* ---- Assoc / Reassoc / Disassoc / Deauth / EAPOL ---- */

/* The 802.11 status to refuse an association with, 0 for none (ZdStationManager.CheckSecurity) */
static uint16_t check_security(struct lwac_app *app, const struct lwac_wlan_auth *w, const uint8_t sta_mac[6],
                               const uint8_t *rsn, size_t len, int has_mde, enum lwac_akm *akm, uint8_t *pmf)
{
    static const uint8_t ccmp[4] = { 0x00, 0x0f, 0xac, 4 };
    uint16_t akms = w->akms;
    struct lwac_sta_entry *s = sta_find(app, sta_mac);
    size_t p;
    *akm = LWAC_AKM_OPEN;
    if (w->sec == LWAC_SEC_OPEN)
        return 0;
    if (parse_rsn_akm(rsn, len, akm, pmf) != 0 || memcmp(rsn + 4, ccmp, 4) != 0 || lw_le16(rsn + 8) != 1 || memcmp(rsn + 10, ccmp, 4) != 0)
        return 40;
    if (!akms) {
        if (w->sec == LWAC_SEC_DOT1X) akms = 1u << LWAC_AKM_DOT1X | 1u << LWAC_AKM_DOT1X_SHA256 | 1u << LWAC_AKM_FT_DOT1X;
        if (w->sec != LWAC_SEC_SAE && w->sec != LWAC_SEC_DOT1X) akms |= 1u << LWAC_AKM_PSK | 1u << LWAC_AKM_PSK_SHA256 | 1u << LWAC_AKM_FT_PSK;
        if (w->sec == LWAC_SEC_SAE || w->sec == LWAC_SEC_PSK_SAE) akms |= 1u << LWAC_AKM_SAE | 1u << LWAC_AKM_FT_SAE;
    }
    if (*akm == LWAC_AKM_OPEN || !(akms >> *akm & 1))
        return 43;
    *pmf = *pmf && w->pmf;
    if (!*pmf && (w->pmf == 2 || *akm == LWAC_AKM_SAE || *akm == LWAC_AKM_FT_SAE))
        return 31;
    if (is_ft(*akm) && (!w->has_mdid || !has_mde))
        return 54;
    if (*akm == LWAC_AKM_SAE || *akm == LWAC_AKM_FT_SAE) {
        /* Straight after SAE the client names no key; one that skipped SAE names the one it kept, which may be the controller's */
        int named = 0, i;
        uint16_t n = 0;
        if (!s || !s->have_sae_pmk || memcmp(s->bssid, w->bssid, 6) != 0)
            return 53;
        p = 14 + 2 + 4 * (size_t)lw_le16(rsn + 14) + 2;
        if (p + 2 <= len)
            n = lw_le16(rsn + p);
        for (i = 0; i < n && p + 2 + 16 * ((size_t)i + 1) <= len; i++)
            named |= memcmp(rsn + p + 2 + 16 * i, s->sae_pmkid, 16) == 0;
        if (n ? !named : !s->sae_fresh)
            return 53;
        return 0;
    }
    return w->sec == LWAC_SEC_DOT1X || w->sec == LWAC_SEC_DPSK || w->has_pmk ? 0 : 1;
}

static void refuse_assoc(struct lwac_app *app, const struct lwac_wlan_auth *w, const uint8_t sta_mac[6], int reassoc,
                         uint16_t cap, const uint8_t *rates, size_t rates_len, uint16_t status)
{
    uint8_t body[6 + LWAC_MAX_RATES];
    uint32_t mask = 0;
    size_t p = 0, n = 6;
    while (p + 2 <= rates_len && p + 2 + rates[p + 1] <= rates_len) {
        mask |= rate_mask(rates + p + 2, rates[p + 1], w->radio);
        p += 2 + (size_t)rates[p + 1];
    }
    lw_put_le16(body, cap);
    lw_put_le16(body + 2, status);
    lw_put_le16(body + 4, 0xc000);
    if (mask)
        n += build_rates_elem(mask, body + 6);
    send_mgmt_frame(app, w->radio, w->wlan_id, reassoc ? 3 : 1, sta_mac, w->bssid, body, n);
    lwac_log(2, "offline association refused with status %u wlan=%u", status, w->wlan_id);
}

void lwac_sta_drop(struct lwac_app *app, const struct lwac_wlan_auth *w, struct lwac_sta_entry *s, uint16_t reason)
{
    uint8_t mob[64];
    size_t mob_len = 0;
    if (w && lwac_build_delete_mobile(w, s->mac, s->aid, reason, mob, sizeof(mob), &mob_len) == 0)
        lwac_sb_send_mob_req(app, mob, mob_len);
    entry_clear(s);
}

void lwac_sta_start_4way(struct lwac_app *app, struct lwac_wlan_auth *w, struct lwac_sta_entry *s)
{
    lwac_rand(s->anonce, 32);
    s->replay = 0;
    s->m3_from = 0;
    s->retries = 0;
    memset(s->kck, 0, 16);
    s->last_m1_len = build_m1(s, s->last_m1);
    s->state = LWAC_STA_M1_SENT;
    s->next_retry_ms = lwac_mono_ms() + 1000;
    lwac_send_eapol(app, w->radio, w->wlan_id, s->mac, w->bssid, s->last_m1, s->last_m1_len);
}

static void handle_assoc(struct lwac_app *app, struct lwac_wlan_auth *w,
                         const uint8_t sta_mac[6], const uint8_t *body, size_t body_len, int reassoc)
{
    size_t ie_off = reassoc ? 10 : 4, p;
    uint16_t cap, listen_iv;
    uint8_t rates[LWAC_MAX_RATES], ht[LWAC_MAX_HT_CAP], rsn[LWAC_MAX_RSN], ft[LWAC_MAX_FT];
    size_t rates_len = 0, ht_len = 0, rsn_len = 0, ft_len = 0;
    uint8_t wmm = 0, qos = 0, pmf = 0, has_mde = 0;
    struct lwac_sta_entry *s;
    uint8_t mob[768];
    size_t mob_len = 0;
    enum lwac_akm akm = LWAC_AKM_OPEN;
    uint16_t status;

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
        } else if (id == 54 && el == 3) {
            has_mde = memcmp(body + p + 2, w->mdid, 2) == 0;
        } else if (id == 221 && el >= 7 && body[p + 2] == 0x00 && body[p + 3] == 0x50 &&
                   body[p + 4] == 0xf2 && body[p + 5] == 0x02) {
            wmm = 1;
            qos = body[p + 8];
        }
        p += 2 + el;
    }

    status = check_security(app, w, sta_mac, rsn, rsn_len, has_mde, &akm, &pmf);
    if (!lwac_auth_admits(&app->auth, w, sta_mac))
        status = 1;
    if (status) {
        refuse_assoc(app, w, sta_mac, reassoc, cap, rates, rates_len, status);
        return;
    }

    s = sta_alloc(app, sta_mac);
    lwac_eap_free(s);
    s->radio = w->radio;
    s->wlan_id = w->wlan_id;
    s->vlan = w->vlan;
    memcpy(s->bssid, w->bssid, 6);
    aid_release(app, sta_mac);
    s->up_kbps = s->down_kbps = 0;
    if (!s->aid) s->aid = alloc_aid(app);
    s->last_seen_ms = lwac_mono_ms();
    s->sta_rsn_len = (uint8_t)rsn_len;
    if (rsn_len) memcpy(s->sta_rsn, rsn, rsn_len);

    if (w->sec != LWAC_SEC_OPEN) {
        /* 802.1X has the handshake of the passphrase networks, with EAP's key */
        s->akm = akm == LWAC_AKM_DOT1X ? LWAC_AKM_PSK : akm == LWAC_AKM_DOT1X_SHA256 ? LWAC_AKM_PSK_SHA256
               : akm == LWAC_AKM_FT_DOT1X ? LWAC_AKM_FT_PSK : akm;
        s->pmf = pmf;
        if (is_ft(akm)) {
            build_fte(app->sb.ac_mac, ft); /* the AP puts it into its Association Response */
            ft_len = LWAC_FTE_LEN;
        }
        if (akm == LWAC_AKM_SAE || akm == LWAC_AKM_FT_SAE) {
            s->sae_fresh = 0;
            memcpy(s->pmk, s->sae_pmk, 32);
        } else if (w->has_pmk) {
            memcpy(s->pmk, w->pmk, 32);
        }
    } else {
        s->akm = LWAC_AKM_OPEN;
    }

    if (lwac_build_add_mobile(active_profile(app), w, sta_mac, s->aid, cap, listen_iv,
                              wmm, qos, rates, rates_len, ht, ht_len, rsn, is_ft(akm) ? 0 : rsn_len, ft, ft_len,
                              mob, sizeof(mob), &mob_len) == 0) {
        lwac_sb_send_mob_req(app, mob, mob_len);
    }

    if (w->sec == LWAC_SEC_OPEN) {
        /* Add Mobile does not set the AP's restriction of a guest */
        if (w->guest) {
            if (lwac_build_restriction(active_profile(app), w, sta_mac, mob, sizeof(mob), &mob_len) != 0) {
                lwac_sta_drop(app, w, s, 8);
                return;
            }
            lwac_sb_send_mob_req(app, mob, mob_len);
        }
        s->state = LWAC_STA_JOINED;
        lwac_log(2, "offline OPEN client joined wlan=%u aid=%u", w->wlan_id, s->aid);
        return;
    }

    if (w->sec == LWAC_SEC_DOT1X)
        lwac_eap_start(app, s);
    else
        lwac_sta_start_4way(app, w, s);
}

static void sta_ptk(struct lwac_sta_entry *s, const struct lwac_wlan_auth *w, const uint8_t kh[6], const uint8_t pmk[32],
                    const uint8_t snonce[32], uint8_t kck[16], uint8_t kek[16], uint8_t tk[16])
{
    if (is_ft(s->akm))
        lwac_ft_ptk(pmk, (const uint8_t *)w->ssid, w->ssid_len, w->mdid, kh, 6, kh, w->bssid, s->mac, s->anonce, snonce, kck, kek, tk, s->ft_r1_name);
    else
        lwac_wpa_ptk(s->akm, pmk, w->bssid, s->mac, s->anonce, snonce, kck, kek, tk);
}

static int try_dpsk_m2(struct lwac_sta_entry *s, const struct lwac_wlan_auth *w, const uint8_t kh[6],
                       const uint8_t *eapol, size_t len, const uint8_t snonce[32])
{
    uint8_t kck[16], kek[16], tk[16], mic[16];
    uint16_t i;
    for (i = 0; i < w->dpsk_count; i++) {
        if (w->dpsk[i].has_mac && memcmp(w->dpsk[i].mac, s->mac, 6) != 0)
            continue;
        sta_ptk(s, w, kh, w->dpsk[i].pmk, snonce, kck, kek, tk);
        if (lwac_wpa_eapol_mic(s->akm, kck, eapol, len, mic) == 0 &&
            memcmp(mic, eapol + 81, 16) == 0) {
            memcpy(s->pmk, w->dpsk[i].pmk, 32);
            memcpy(s->kck, kck, 16);
            memcpy(s->kek, kek, 16);
            memcpy(s->tk, tk, 16);
            if (w->dpsk[i].vlan)
                s->vlan = w->dpsk[i].vlan;
            s->up_kbps = w->dpsk[i].up_kbps;
            s->down_kbps = w->dpsk[i].down_kbps;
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

    /* Its keys are for the network it associated with */
    if (s && memcmp(s->bssid, w->bssid, 6) != 0)
        return;
    if (s && s->eap && len >= 4 && eapol[1] != 3) {
        lwac_eap_rx(app, w, s, eapol, len);
        return;
    }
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
            ok = (try_dpsk_m2(s, w, app->sb.ac_mac, eapol, elen, eapol + 17) == 0);
        } else {
            sta_ptk(s, w, app->sb.ac_mac, s->pmk, eapol + 17, s->kck, s->kek, s->tk);
            if (lwac_wpa_eapol_mic(s->akm, s->kck, eapol, elen, mic) == 0 &&
                memcmp(mic, eapol + 81, 16) == 0)
                ok = 1;
        }
        if (!ok) {
            lwac_log(2, "offline EAPOL M2 wrong key wlan=%u", w->wlan_id);
            return;
        }
        if (is_ft(s->akm)) {
            /* Message 2 has the association's RSN element with PMKR1Name as its PMKID */
            uint8_t want[LWAC_MAX_RSN + 18];
            size_t n = rsn_with_pmkid(s->sta_rsn, s->sta_rsn_len, s->ft_r1_name, want, sizeof(want));
            if (!n || dlen < n || memcmp(eapol + 99, want, n) != 0)
                return;
        } else if (s->sta_rsn_len && (dlen < s->sta_rsn_len || memcmp(eapol + 99, s->sta_rsn, s->sta_rsn_len) != 0))
            return;
        s->last_m3_len = build_m3(s, w, app->sb.ac_mac, s->last_m3);
        if (!s->last_m3_len)
            return;
        s->state = LWAC_STA_M3_SENT;
        s->retries = 0;
        s->next_retry_ms = lwac_mono_ms() + 1000;
        lwac_send_eapol(app, w->radio, w->wlan_id, sta_mac, w->bssid, s->last_m3, s->last_m3_len);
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
                                         s->up_kbps, s->down_kbps, mob, sizeof(mob), &mob_len) == 0) {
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
            if (s && memcmp(s->bssid, w->bssid, 6) != 0)
                return; /* it leaves the network it had before */
            aid_release(app, mac + 10);
            if (s) {
                uint8_t mob[64];
                size_t mob_len = 0;
                if (lwac_build_delete_mobile(w, s->mac, s->aid, 8, mob, sizeof(mob), &mob_len) == 0)
                    lwac_sb_send_mob_req(app, mob, mob_len);
                entry_clear(s);
            }
        }
    } else if (type == 2 && (subtype & 4) == 0) {
        size_t pay = 24 + ((subtype & 8) ? 4 : 0);
        if (flen >= pay + 8 && memcmp(mac + pay, k_eapol_snap, 8) == 0)
            handle_eapol(app, w, mac + 10, mac + pay + 8, (size_t)flen - pay - 8);
    }
}

/* Reads the settings again. A WPA3 key kept for a client ends with the password it came from. */
int lwac_sta_reload_auth(struct lwac_app *app)
{
    struct { uint8_t bssid[6]; char pass[LWAC_MAX_PASS + 1]; } old[LWAC_MAX_WLANS];
    int i, j, rc;
    for (j = 0; j < LWAC_MAX_WLANS; j++) {
        memcpy(old[j].bssid, app->auth.wlans[j].bssid, 6);
        memcpy(old[j].pass, app->auth.wlans[j].pass, sizeof(old[j].pass));
    }
    rc = lwac_auth_load(&app->auth, app->auth_path);
    for (i = 0; i < LWAC_MAX_STAS; i++) {
        struct lwac_sta_entry *s = &app->stas[i];
        const struct lwac_wlan_auth *w = s->have_sae_pmk ? lwac_auth_find_bssid(&app->auth, s->bssid) : NULL;
        int same = 0;
        for (j = 0; w && j < LWAC_MAX_WLANS; j++)
            same |= memcmp(old[j].bssid, s->bssid, 6) == 0 && memcmp(old[j].pass, w->pass, sizeof(old[j].pass)) == 0;
        if (same)
            continue;
        s->have_sae_pmk = s->sae_fresh = 0;
        memset(s->sae_pmk, 0, sizeof(s->sae_pmk));
    }
    memset(old, 0, sizeof(old));
    return rc;
}

void lwac_sta_tick(struct lwac_app *app, int64_t now_ms)
{
    int i;
    for (i = 0; i < LWAC_MAX_STAS; i++) {
        struct lwac_sta_entry *s = &app->stas[i];
        struct lwac_wlan_auth *w;
        if (s->state == LWAC_STA_EAP)
            lwac_eap_tick(app, s, now_ms);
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
            lwac_send_eapol(app, w->radio, w->wlan_id, s->mac, w->bssid, s->last_m1, s->last_m1_len);
        } else {
            s->last_m3_len = build_m3(s, w, app->sb.ac_mac, s->last_m3);
            if (s->last_m3_len)
                lwac_send_eapol(app, w->radio, w->wlan_id, s->mac, w->bssid, s->last_m3, s->last_m3_len);
        }
    }
}
