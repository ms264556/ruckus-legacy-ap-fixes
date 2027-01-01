// SPDX-License-Identifier: MIT
/*
 * lwac_sta.c - Local station authenticator for offline mode (12222 data channel + 0x27 Mobile Configure).
 * Supports Open, WPA2-PSK (AKM 2 & 6), WPA3-SAE (AKM 8, H&P + H2E, PMF), WPA2/WPA3 transition, DPSK and 802.11r,
 * renews the group keys while the controller is away,
 * emitting exact ZdWireProfile layouts for ZD 9.8.3 / 9.12.3 / 10.1.2 / 10.3.1 / 10.5.1 and Unleashed 200.7 / 200.15 / 200.19.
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
    static const struct gap_op g_add_20019[] = { { 94, 7 } };
    static const struct gap_op g_add_9x[]   = { { 0x4b, -6 } };
    static const struct gap_op g_sta_20015[] = { { 4 + 0x12, 25 } };
    static const struct gap_op g_sta_1012[]  = { { 4 + 0x12, -1 }, { 4 + 0x19, -1 } };
    static const struct gap_op g_sta_9x[]    = { { 4 + 0x0f, -4 }, { 4 + 0x19, -1 } };

    uint8_t add[94], add_p[101], vnd[512], vnd_p[512];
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

    if (prof == LWAC_PROF_ZD1012 || prof == LWAC_PROF_UL2007)
        add_plen = apply_gaps(add, 94, g_add_1012, 1, add_p);
    else if (prof == LWAC_PROF_UL20019)
        add_plen = apply_gaps(add, 94, g_add_20019, 1, add_p);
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

    if (prof == LWAC_PROF_UL20015 || prof == LWAC_PROF_UL20019)
        vnd_plen = apply_gaps(vnd, vnd_len, g_sta_20015, 1, vnd_p);
    else if (prof == LWAC_PROF_ZD1012 || prof == LWAC_PROF_UL2007)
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

    if (prof == LWAC_PROF_ZD1012 || prof == LWAC_PROF_UL2007)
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
    uint8_t dg[LWAC_DATA_HDR_LEN + 24 + LWAC_MAX_ASSOC_ANSWER];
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

static int send_eapol(struct lwac_app *app, uint8_t radio, uint16_t wlan_id,
                      const uint8_t dst[6], const uint8_t bssid[6],
                      const uint8_t *eapol, size_t eapol_len, int protect)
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
    dg[7] = protect ? 0x42 : 0x02; /* FromDS */
    memcpy(dg + 6 + 4, dst, 6);
    memcpy(dg + 6 + 10, bssid, 6);
    memcpy(dg + 6 + 16, bssid, 6);
    memcpy(dg + 6 + 24, k_eapol_snap, 8);
    memcpy(dg + 6 + 32, eapol, eapol_len);
    return app->test_sb_send
        ? app->test_sb_send(app->test_ctx, 1, dg, LWAC_DATA_HDR_LEN + flen)
        : lwac_transport_send(&app->tr, 1, dg, LWAC_DATA_HDR_LEN + flen);
}

int lwac_send_eapol(struct lwac_app *app, uint8_t radio, uint16_t wlan_id,
                    const uint8_t dst[6], const uint8_t bssid[6],
                    const uint8_t *eapol, size_t eapol_len)
{
    return send_eapol(app, radio, wlan_id, dst, bssid, eapol, eapol_len, 0);
}

/* ---- Station table helpers ---- */

struct lwac_peer *lwac_peer_find(struct lwac_app *app, const uint8_t mac[6])
{
    int i;
    for (i = 0; i < app->peer_top; i++)
        if (app->peers[i].used && memcmp(app->peers[i].mac, mac, 6) == 0)
            return &app->peers[i];
    return NULL;
}

/* The client anew: what is known of it from before is gone */
static struct lwac_peer *peer_set(struct lwac_app *app, const uint8_t mac[6], uint8_t radio, uint16_t wlan_id, uint16_t aid)
{
    struct lwac_peer *p = lwac_peer_find(app, mac);
    int i;
    for (i = 0; !p && i < LWAC_MAX_PEERS; i++)
        if (!app->peers[i].used) {
            p = &app->peers[i];
            if (i >= app->peer_top)
                app->peer_top = i + 1;
        }
    if (!p) {
        app->peers_lost = 1;
        return NULL;
    }
    memset(p, 0, sizeof(*p));
    p->used = 1;
    p->radio = radio;
    p->wlan_id = wlan_id;
    p->aid = aid;
    p->since_ms = lwac_mono_ms();
    memcpy(p->mac, mac, 6);
    return p;
}

static void peer_remove(struct lwac_app *app, const uint8_t mac[6])
{
    struct lwac_peer *p = lwac_peer_find(app, mac);
    if (p)
        memset(p, 0, sizeof(*p));
    while (app->peer_top > 0 && !app->peers[app->peer_top - 1].used)
        app->peer_top--;
    if (!app->peer_top)
        app->peers_lost = 0;
}

static struct lwac_net *net_find(struct lwac_app *app, uint8_t radio, uint16_t wlan_id)
{
    int i;
    for (i = 0; i < LWAC_MAX_WLANS; i++)
        if (app->nets[i].used && app->nets[i].radio == radio && app->nets[i].wlan_id == wlan_id)
            return &app->nets[i];
    return NULL;
}

static uint16_t net_gen(struct lwac_app *app, uint8_t radio, uint16_t wlan_id)
{
    const struct lwac_net *n = net_find(app, radio, wlan_id);
    return n ? n->gen : 0;
}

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

/* Clears an active session while keeping its SAE PMKSA so a returning client can reuse it */
static void entry_leave(struct lwac_sta_entry *s)
{
    if (s->have_sae_pmk) {
        uint8_t mac[6], bssid[6], radio = s->radio, sae_pmk[32], sae_pmkid[16];
        uint16_t wlan_id = s->wlan_id;
        int64_t last_seen_ms = s->last_seen_ms;
        memcpy(mac, s->mac, 6);
        memcpy(bssid, s->bssid, 6);
        memcpy(sae_pmk, s->sae_pmk, 32);
        memcpy(sae_pmkid, s->sae_pmkid, 16);
        entry_clear(s);
        s->state = LWAC_STA_CACHED;
        memcpy(s->mac, mac, 6);
        memcpy(s->bssid, bssid, 6);
        s->radio = radio;
        s->wlan_id = wlan_id;
        memcpy(s->sae_pmk, sae_pmk, 32);
        memcpy(s->sae_pmkid, sae_pmkid, 16);
        s->have_sae_pmk = 1;
        s->sae_fresh = 0;
        s->last_seen_ms = last_seen_ms;
        return;
    }
    entry_clear(s);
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
    entry_clear(s);
    memcpy(s->mac, mac, 6);
    return s;
}

static uint16_t alloc_aid(struct lwac_app *app)
{
    int tries, i;
    for (tries = 0; tries < LWAC_MAX_AID; tries++) {
        int taken = 0;
        app->next_aid++;
        if (app->next_aid == 0 || app->next_aid > LWAC_MAX_AID)
            app->next_aid = 1;
        for (i = 0; !taken && i < app->peer_top; i++)
            taken = app->peers[i].used && app->peers[i].aid == app->next_aid;
        for (i = 0; !taken && i < LWAC_MAX_STAS; i++)
            taken = app->stas[i].state != LWAC_STA_FREE && app->stas[i].aid == app->next_aid;
        if (!taken)
            break;
    }
    return app->next_aid;
}

static struct lwac_watch *watch_find(struct lwac_app *app, const uint8_t mac[6], const uint8_t bssid[6])
{
    int i;
    for (i = 0; i < LWAC_WATCH; i++)
        if (app->watch[i].used && memcmp(app->watch[i].mac, mac, 6) == 0 && memcmp(app->watch[i].bssid, bssid, 6) == 0)
            return &app->watch[i];
    return NULL;
}

/* A sign-in seen whole: with its keys the client can get new group keys once the controller is away */
static void peer_learn(struct lwac_app *app, struct lwac_peer *p, const struct lwac_watch *k, uint64_t replay)
{
    p->keyed = 1;
    p->akm = k->akm;
    p->pmf = k->pmf;
    p->vlan = k->vlan;
    p->replay = replay;
    p->have = net_gen(app, p->radio, p->wlan_id);
    memcpy(p->kck, k->kck, 16);
    memcpy(p->kek, k->kek, 16);
}

/* A Mobile Configure Request of the controller on its way to the AP: which clients the AP has */
void lwac_sta_note_mobile(struct lwac_app *app, const uint8_t *payload, size_t len)
{
    size_t p = 0;
    while (p + 3 <= len) {
        uint8_t t = payload[p];
        uint16_t l = lw_be16(payload + p + 1);
        const uint8_t *v = payload + p + 3, *vnd;
        struct lwac_sta_entry *s;
        struct lwac_peer *e;
        if (p + 3 + l > len)
            break;
        p += 3 + (size_t)l;
        vnd = payload + p;
        if (t == LWAPP_EL_ADD_MOBILE && l >= 9) {
            uint16_t wlan_id = l >= 0x39 ? lw_be16(v + 0x37) : 0;
            const struct lwac_wlan_auth *w = lwac_auth_find_id(&app->auth, v[0], wlan_id);
            const struct lwac_watch *k = w ? watch_find(app, v + 3, w->bssid) : NULL;
            e = peer_set(app, v + 3, v[0], wlan_id, lw_be16(v + 1));
            if (e && k && k->ft && k->have_keys)
                peer_learn(app, e, k, 0);
            s = sta_find(app, v + 3);
        } else if (t == LWAPP_EL_DEL_MOBILE && l >= 7) {
            e = lwac_peer_find(app, v + 1);
            /* After a fast transition it ends the network the client left; the vendor element names that */
            if (e && (e->radio != v[0] || (p + 3 + 9 <= len && vnd[0] == LWAPP_EL_VENDOR && lw_be16(vnd + 3 + 4) == 0x000b &&
                                           lw_be16(vnd + 3 + 7) != e->wlan_id)))
                continue;
            peer_remove(app, v + 1);
            s = sta_find(app, v + 1);
        } else
            continue;
        /* The controller has the client now */
        if (s)
            entry_clear(s);
    }
}

/* The AP's report that a client is gone (module word 0x02000036): reason, client, BSSID */
void lwac_sta_note_report(struct lwac_app *app, const uint8_t *payload, size_t len)
{
    uint32_t word;
    size_t n;
    const uint8_t *b = lwac_ipc_body(payload, len, &word, &n);
    const struct lwac_wlan_auth *w;
    const struct lwac_peer *p;
    if (!b || n < 14 || word != 0x02000036u)
        return;
    p = lwac_peer_find(app, b + 2);
    w = lwac_auth_find_bssid(&app->auth, b + 8);
    /* The report of its last stay may come after it joined again */
    if (p && w && w->radio == p->radio && w->wlan_id == p->wlan_id && lwac_mono_ms() - p->since_ms >= 2000)
        peer_remove(app, b + 2);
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

/* Where clients have VLANs of their own, each VLAN's broadcasts are encrypted with that VLAN's key */
static const uint8_t *gtk_of(const struct lwac_wlan_auth *w, uint16_t vlan, uint8_t *id)
{
    uint16_t i;
    for (i = 0; i < w->vgtk_count; i++)
        if (w->vgtk[i].vlan == vlan) {
            *id = w->vgtk[i].gtk_id;
            return w->vgtk[i].gtk;
        }
    *id = w->gtk_id;
    return w->gtk;
}

/* The group keys as message 3 and the group key handshake carry them, padded for the key wrap */
static size_t put_group_kdes(uint8_t *kd, size_t n, uint8_t gtk_id, const uint8_t gtk[16], int with_igtk, uint8_t igtk_id, const uint8_t igtk[16])
{
    static const uint8_t g[6] = { 0xdd, 0x16, 0x00, 0x0f, 0xac, 0x01 }, ig[6] = { 0xdd, 0x1c, 0x00, 0x0f, 0xac, 0x09 };
    memcpy(kd + n, g, 6); n += 6;
    kd[n++] = gtk_id; kd[n++] = 0;
    memcpy(kd + n, gtk, 16); n += 16;
    if (with_igtk) {
        memcpy(kd + n, ig, 6); n += 6;
        kd[n++] = igtk_id;
        memset(kd + n, 0, 7); n += 7;
        memcpy(kd + n, igtk, 16); n += 16;
    }
    return n;
}

static size_t pad_key_data(uint8_t *kd, size_t n)
{
    if (n % 8 != 0) {
        kd[n++] = 0xdd;
        while (n % 8 != 0)
            kd[n++] = 0;
    }
    return n;
}

/* The RSN extension element of the beacon, which message 3 repeats: of a WPA3 network on 200.19 (ZdFtAuthenticator.BssRsnExtension) */
size_t lwac_beacon_rsnx(const struct lwac_app *app, const struct lwac_wlan_auth *w, uint8_t *out)
{
    if (w->sec != LWAC_SEC_SAE || active_profile(app) != LWAC_PROF_UL20019)
        return 0;
    out[0] = 0xf4; out[1] = 1; out[2] = 0x20;
    return 3;
}

static size_t build_m3(const struct lwac_app *app, struct lwac_sta_entry *s, const struct lwac_wlan_auth *w, uint8_t out[LWAC_MAX_EAPOL])
{
    const uint8_t *kh = app->sb.ac_mac;
    uint8_t kd[320], wrapped[328], mic[16];
    size_t kd_len = 0, wlen, len;
    uint16_t info = (uint16_t)(0x13c8 | eapol_ver(s->akm));
    uint8_t gtk_id;
    const uint8_t *gtk = gtk_of(w, s->vlan, &gtk_id);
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
    kd_len += lwac_beacon_rsnx(app, w, kd + kd_len);
    kd_len = put_group_kdes(kd, kd_len, gtk_id, gtk, s->pmf && w->has_igtk, w->igtk_id, w->igtk);
    if (is_ft(s->akm)) {
        /* The reassociation deadline (1000 time units) and the key lifetime (12 h) follow the FT element */
        static const uint8_t tie[14] = { 56, 5, 1, 0xe8, 0x03, 0, 0, 56, 5, 2, 0xc0, 0xa8, 0, 0 };
        build_fte(kh, kd + kd_len);
        kd_len += LWAC_FTE_LEN;
        memcpy(kd + kd_len, tie, sizeof(tie));
        kd_len += sizeof(tie);
    }
    kd_len = pad_key_data(kd, kd_len);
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

/* A client that may not join: the status, noted for the controller */
static uint16_t not_admitted(struct lwac_app *app, const struct lwac_wlan_auth *w, const uint8_t mac[6])
{
    if (lwac_auth_admits(&app->auth, w, mac))
        return 0;
    lwac_store_refusal(app, w, mac, lwac_auth_blocked(&app->auth, mac) ? LWAC_REFUSED_BLOCKED : LWAC_REFUSED_NOT_APPROVED, lwac_mono_ms());
    return 1;
}

/* ---- SAE Auth handling (Commit / Confirm) ---- */

/* The answer to an SAE commit */
static void send_sae_commit(struct lwac_app *app, const struct lwac_wlan_auth *w, const struct lwac_sta_entry *s)
{
    uint8_t reply[104];
    lw_put_le16(reply, 3);
    lw_put_le16(reply + 2, 1);
    lw_put_le16(reply + 4, s->h2e ? 126 : 0);
    lw_put_le16(reply + 6, 19);
    memcpy(reply + 8, s->sae_scalar, 32);
    memcpy(reply + 40, s->sae_elem, 64);
    send_mgmt_frame(app, w->radio, w->wlan_id, 11, s->mac, w->bssid, reply, sizeof(reply));
}

static void handle_sae_auth(struct lwac_app *app, struct lwac_wlan_auth *w,
                            const uint8_t sta_mac[6], const uint8_t *body, size_t body_len)
{
    uint16_t seq, status, group;
    struct lwac_sta_entry *s;
    uint8_t reply[128];
    if (w->sec != LWAC_SEC_SAE && w->sec != LWAC_SEC_PSK_SAE)
        return;
    if (body_len < 6 || not_admitted(app, w, sta_mac))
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
        /* The same once more, as the answer was late: its confirm will be to the first one */
        s = sta_find(app, sta_mac);
        if (s && s->state == LWAC_STA_SAE_COMMITTED && s->h2e == h2e && memcmp(s->bssid, w->bssid, 6) == 0 &&
            memcmp(s->sae_peer_scalar, body + 8, 32) == 0 && memcmp(s->sae_peer_elem, body + 40, 64) == 0) {
            send_sae_commit(app, w, s);
            return;
        }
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

        send_sae_commit(app, w, s);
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
            lwac_store_refusal(app, w, sta_mac, LWAC_REFUSED_PASSWORD, lwac_mono_ms());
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

static const uint8_t k_ccmp[4] = { 0x00, 0x0f, 0xac, 4 };

static int akm_allowed(const struct lwac_wlan_auth *w, enum lwac_akm akm)
{
    uint16_t akms = w->akms;
    if (!akms) {
        if (w->sec == LWAC_SEC_DOT1X) akms = 1u << LWAC_AKM_DOT1X | 1u << LWAC_AKM_DOT1X_SHA256 | 1u << LWAC_AKM_FT_DOT1X;
        if (w->sec != LWAC_SEC_SAE && w->sec != LWAC_SEC_DOT1X) akms |= 1u << LWAC_AKM_PSK | 1u << LWAC_AKM_PSK_SHA256 | 1u << LWAC_AKM_FT_PSK;
        if (w->sec == LWAC_SEC_SAE || w->sec == LWAC_SEC_PSK_SAE) akms |= 1u << LWAC_AKM_SAE | 1u << LWAC_AKM_FT_SAE;
    }
    return akm != LWAC_AKM_OPEN && (akms >> akm & 1);
}

/* 802.1X has the handshake of the passphrase networks, with EAP's key */
static enum lwac_akm handshake_akm(enum lwac_akm akm)
{
    return akm == LWAC_AKM_DOT1X ? LWAC_AKM_PSK : akm == LWAC_AKM_DOT1X_SHA256 ? LWAC_AKM_PSK_SHA256
         : akm == LWAC_AKM_FT_DOT1X ? LWAC_AKM_FT_PSK : akm;
}

/* ---- 802.11r between APs without the controller (ZdFtAuthenticator.cs) ---- */

#define FT_WAIT_MS     5000
#define FT_ANSWER_MS   5000
#define FT_LIFETIME_MS (12 * 3600 * 1000LL)   /* as message 3 says */

static int differs(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    size_t i;
    for (i = 0; i < n; i++)
        d |= a[i] ^ b[i];
    return d != 0;
}

struct ft_ies { const uint8_t *rsn, *mde, *fte, *rsnxe; int ric; };
static size_t ie_len(const uint8_t *ie) { return ie ? 2 + (size_t)ie[1] : 0; }

/* -1: an element past the end, or one twice that may come once */
static int ft_elements(const uint8_t *b, size_t len, struct ft_ies *e)
{
    size_t p = 0;
    memset(e, 0, sizeof(*e));
    while (p < len) {
        const uint8_t **at = NULL;
        if (p + 2 > len || p + 2 + b[p + 1] > len)
            return -1;
        if (b[p] == 48) at = &e->rsn;
        else if (b[p] == 54) at = &e->mde;
        else if (b[p] == 55) at = &e->fte;
        else if (b[p] == 244) at = &e->rsnxe;
        else if (b[p] == 57) e->ric = 1;
        if (at && *at)
            return -1;
        if (at)
            *at = b + p;
        p += 2 + (size_t)b[p + 1];
    }
    return 0;
}

struct fte { uint8_t count, r0kh_len; const uint8_t *mic, *anonce, *snonce, *r0kh, *r1kh; };

static int fte_parse(const uint8_t *ie, struct fte *f)
{
    size_t len = ie_len(ie), p = 84;
    memset(f, 0, sizeof(*f));
    if (len < 84)
        return -1;
    f->count = ie[3];
    f->mic = ie + 4;
    f->anonce = ie + 20;
    f->snonce = ie + 52;
    while (p < len) {
        uint8_t n;
        if (p + 2 > len || p + 2 + ie[p + 1] > len)
            return -1;
        n = ie[p + 1];
        if (ie[p] == 1) {
            if (n != 6 || f->r1kh) return -1;
            f->r1kh = ie + p + 2;
        } else if (ie[p] == 3) {
            if (n < 1 || n > 48 || f->r0kh) return -1;
            f->r0kh = ie + p + 2;
            f->r0kh_len = n;
        }
        p += 2 + (size_t)n;
    }
    return 0;
}

static int ft_claimed(const uint8_t *b, size_t len)
{
    size_t p;
    for (p = 0; p + 2 <= len && p + 2 + b[p + 1] <= len; p += 2 + (size_t)b[p + 1])
        if (b[p] == 55 && b[p + 1] >= 82 && b[p + 3] != 0)
            return 1;
    return 0;
}

/* The AKM, whether the client protects its management frames, and its one key name */
static uint16_t ft_rsn(const struct lwac_wlan_auth *w, const uint8_t *rsn, enum lwac_akm *akm, uint8_t *pmf, const uint8_t **name)
{
    size_t len = ie_len(rsn), p;
    *name = NULL;
    if (!rsn || parse_rsn_akm(rsn, len, akm, pmf) != 0 || memcmp(rsn + 4, k_ccmp, 4) != 0 || lw_le16(rsn + 8) != 1 || memcmp(rsn + 10, k_ccmp, 4) != 0)
        return 40;
    if (!is_ft(*akm) || !akm_allowed(w, *akm))
        return 43;
    p = 14 + 2 + 4 * (size_t)lw_le16(rsn + 14) + 2;
    if (p + 18 <= len && lw_le16(rsn + p) == 1)
        *name = rsn + p + 2;
    return 0;
}

static int ft_domain(const struct lwac_wlan_auth *w, const uint8_t *mde)
{
    return mde && mde[1] == 3 && memcmp(mde + 2, w->mdid, 2) == 0;
}

/*
 * The key a client's 802.11r hierarchy starts from. A passphrase is the same on every AP. WPA3 and 802.1X have one per
 * client, which only the AP that it signed in at has.
 */
static int ft_key(struct lwac_app *app, const struct lwac_wlan_auth *w, const uint8_t sta[6], struct lwac_ft_wait *k)
{
    const struct lwac_sta_entry *s = sta_find(app, sta);
    const struct lwac_wlan_auth *at;
    int64_t now = lwac_mono_ms();
    if (k->akm == LWAC_AKM_FT_PSK) {
        memcpy(k->xxkey, w->pmk, 32);
        k->vlan = w->vlan;
        k->ft_until_ms = now + FT_LIFETIME_MS;
        return w->has_pmk ? 0 : -1;
    }
    if (!s || s->state != LWAC_STA_JOINED || s->ft_akm != k->akm || now >= s->ft_until_ms) {
        const struct lwac_ft_cache *c = lwac_ft_cache_find(app, w, sta, k->akm, now);
        if (!c)
            return -1;
        memcpy(k->xxkey, c->xxkey, 32);
        k->vlan = c->vlan;
        k->ft_until_ms = c->until_ms;
        return 0;
    }
    at = lwac_auth_find_bssid(&app->auth, s->bssid);
    if (!at || !at->has_mdid || memcmp(at->mdid, w->mdid, 2) != 0 || at->ssid_len != w->ssid_len || memcmp(at->ssid, w->ssid, w->ssid_len) != 0)
        return -1;
    memcpy(k->xxkey, s->pmk, 32);
    k->vlan = s->vlan;
    k->ft_until_ms = s->ft_until_ms;
    return 0;
}

/* The client's answered Authentication, or the place for one: a free one, else the oldest */
static struct lwac_ft_wait *ft_wait_find(struct lwac_app *app, const uint8_t mac[6], int place)
{
    struct lwac_ft_wait *k = NULL;
    int i;
    for (i = 0; i < LWAC_FT_PENDING; i++) {
        struct lwac_ft_wait *f = &app->ft[i];
        if (f->used && memcmp(f->mac, mac, 6) == 0)
            return f;
        if (place && (!k || (k->used && (!f->used || f->until_ms < k->until_ms))))
            k = f;
    }
    return k;
}

static uint16_t ft_authenticate(struct lwac_app *app, const struct lwac_wlan_auth *w, const uint8_t sta[6],
                                const uint8_t *b, size_t len, uint8_t *reply, size_t cap, size_t *reply_len)
{
    static const uint8_t none[6] = {0};
    const uint8_t *kh = app->sb.ac_mac, *name;
    struct ft_ies e;
    struct fte f;
    struct lwac_ft_wait k, *at;
    uint8_t r0_name[16], r1[32], pmf, *fte;
    uint16_t status;
    size_t n;
    if (!w->has_mdid || memcmp(kh, none, 6) == 0)
        return 1;
    memset(&k, 0, sizeof(k));
    if (ft_elements(b, len, &e) != 0)
        return 40;
    if ((status = ft_rsn(w, e.rsn, &k.akm, &pmf, &name)) != 0)
        return status;
    if (!ft_domain(w, e.mde))
        return 54;
    if (fte_parse(e.fte, &f) != 0 || !f.r0kh)
        return 55;
    if (!name || f.r0kh_len != 6 || memcmp(f.r0kh, kh, 6) != 0 || ft_key(app, w, sta, &k) != 0 ||
        lwac_ft_r1(k.xxkey, (const uint8_t *)w->ssid, w->ssid_len, w->mdid, kh, 6, kh, sta, r0_name, r1, k.r1_name) != 0 ||
        differs(name, r0_name, 16))
        return 53;
    n = rsn_with_pmkid(w->rsn, w->rsn_len, r0_name, reply, cap - 5 - LWAC_FTE_LEN);
    if (!n)
        return 1;
    at = ft_wait_find(app, sta, 0);
    if (at && memcmp(at->bssid, w->bssid, 6) == 0 && at->akm == k.akm &&
        memcmp(at->snonce, f.snonce, 32) == 0 && !differs(at->xxkey, k.xxkey, 32) &&
        lwac_mono_ms() < at->until_ms) {
        k = *at;
    } else {
        k.used = 1;
        memcpy(k.mac, sta, 6);
        memcpy(k.bssid, w->bssid, 6);
        memcpy(k.snonce, f.snonce, 32);
        lwac_rand(k.anonce, 32);
        lwac_ft_ptk_of_r1(r1, w->bssid, sta, k.anonce, k.snonce, k.kck, k.kek, k.tk);
        k.until_ms = lwac_mono_ms() + FT_WAIT_MS;
        at = ft_wait_find(app, sta, 1);
        *at = k;
    }
    memset(r1, 0, sizeof(r1));
    reply[n++] = 54; reply[n++] = 3; reply[n++] = w->mdid[0]; reply[n++] = w->mdid[1]; reply[n++] = 0;
    fte = reply + n;
    build_fte(kh, fte);
    memcpy(fte + 20, k.anonce, 32);
    memcpy(fte + 52, k.snonce, 32);
    *reply_len = n + LWAC_FTE_LEN;
    return 0;
}

static void handle_ft_auth(struct lwac_app *app, const struct lwac_wlan_auth *w, const uint8_t sta[6], const uint8_t *b, size_t len)
{
    uint8_t reply[6 + LWAC_MAX_RSN + 18 + 5 + LWAC_FTE_LEN];
    size_t n = 0;
    uint16_t status = ft_authenticate(app, w, sta, b, len, reply + 6, sizeof(reply) - 6, &n);
    lw_put_le16(reply, 2);
    lw_put_le16(reply + 2, 2);
    lw_put_le16(reply + 4, status);
    send_mgmt_frame(app, w->radio, w->wlan_id, 11, sta, w->bssid, reply, 6 + (status ? 0 : n));
    lwac_log(2, "offline fast transition authentication status=%u wlan=%u", status, w->wlan_id);
}

/* The status of a Reassociation Request that goes on from an answered Authentication, which *k gets */
static uint16_t ft_check(struct lwac_app *app, const struct lwac_wlan_auth *w, const uint8_t sta[6],
                         const uint8_t *b, size_t len, struct lwac_ft_wait *k, uint8_t *pmf)
{
    struct lwac_ft_wait *at = ft_wait_find(app, sta, 0), now;
    const uint8_t *kh = app->sb.ac_mac, *name;
    struct ft_ies e;
    struct fte f;
    enum lwac_akm akm;
    uint8_t mic[16];
    uint16_t status;
    memset(k, 0, sizeof(*k));
    if (!at || memcmp(at->bssid, w->bssid, 6) != 0)
        return 53;
    /* The key may have ended since, by its age or by a change of the password */
    memset(&now, 0, sizeof(now));
    now.akm = at->akm;
    if (lwac_mono_ms() >= at->until_ms || ft_key(app, w, sta, &now) != 0 || differs(now.xxkey, at->xxkey, 32)) {
        memset(at, 0, sizeof(*at));
        return 53;
    }
    if (ft_elements(b, len, &e) != 0)
        return 40;
    if ((status = ft_rsn(w, e.rsn, &akm, pmf, &name)) != 0)
        return status;
    if (akm != at->akm)
        return 43;
    *pmf = *pmf && w->pmf;
    if (!*pmf && (w->pmf == 2 || akm == LWAC_AKM_FT_SAE))
        return 31;
    if (!name || differs(name, at->r1_name, 16))
        return 53;
    if (!ft_domain(w, e.mde))
        return 54;
    if (fte_parse(e.fte, &f) != 0 || e.ric || f.count != (e.rsnxe ? 4 : 3) || differs(f.anonce, at->anonce, 32) || differs(f.snonce, at->snonce, 32) ||
        !f.r0kh || f.r0kh_len != 6 || memcmp(f.r0kh, kh, 6) != 0 || !f.r1kh || memcmp(f.r1kh, kh, 6) != 0 ||
        lwac_ft_mic(at->kck, sta, w->bssid, 5, e.rsn, ie_len(e.rsn), e.mde, ie_len(e.mde), e.fte, ie_len(e.fte), e.rsnxe, ie_len(e.rsnxe), mic) != 0 ||
        differs(mic, f.mic, 16))
        return 55;
    *k = *at;
    memset(at, 0, sizeof(*at));
    return w->has_gtk && (!*pmf || w->has_igtk) ? 0 : 1;
}

/* The client's entry is the new network's from here on. What it leaves on this AP ends once it has its key. */
static void ft_move(struct lwac_app *app, const struct lwac_wlan_auth *w, struct lwac_sta_entry *s, const struct lwac_ft_wait *k, uint8_t pmf)
{
    const struct lwac_peer *p = lwac_peer_find(app, s->mac);
    int same = p && p->radio == w->radio && p->wlan_id == w->wlan_id;
    s->from_set = p && !same;
    if (s->from_set) {
        s->from_radio = p->radio;
        s->from_wlan = p->wlan_id;
        s->from_aid = p->aid;
    }
    s->aid = same ? p->aid : 0;
    if (!s->aid)
        s->aid = alloc_aid(app);
    s->state = LWAC_STA_FT_ADD;
    s->radio = w->radio;
    s->wlan_id = w->wlan_id;
    memcpy(s->bssid, w->bssid, 6);
    s->vlan = k->vlan;
    s->up_kbps = s->down_kbps = 0;
    s->akm = handshake_akm(k->akm);
    s->ft_akm = k->akm;
    s->ft_until_ms = k->ft_until_ms;
    s->pmf = pmf;
    s->have_sae_pmk = s->sae_fresh = 0;   /* a WPA3 key is one BSS's */
    memcpy(s->pmk, k->xxkey, 32);
    memcpy(s->ft_r1_name, k->r1_name, 16);
    memcpy(s->kck, k->kck, 16);
    memcpy(s->kek, k->kek, 16);
    memcpy(s->tk, k->tk, 16);
    s->replay = s->m3_from = 0;
    s->m3_gen = net_gen(app, w->radio, w->wlan_id);
    s->last_seen_ms = lwac_mono_ms();
    s->next_retry_ms = s->last_seen_ms + FT_ANSWER_MS;
}

/* The FT element of the Reassociation Response, with the group keys: the AP puts it in. 0 when that failed. */
static size_t ft_response(struct lwac_app *app, const struct lwac_wlan_auth *w, const struct lwac_sta_entry *s, const struct lwac_ft_wait *k,
                          const uint8_t *rsn, size_t rsn_len, const uint8_t *rsnx, size_t rsnx_len, uint8_t out[LWAC_MAX_FT])
{
    uint8_t mde[5] = { 54, 3, w->mdid[0], w->mdid[1], 0 }, mic[16], id;
    const uint8_t *gtk = gtk_of(w, s->vlan, &id);
    size_t n = LWAC_FTE_LEN;
    build_fte(app->sb.ac_mac, out);
    memset(out + n, 0, LWAC_MAX_FT - n);
    out[3] = rsnx_len ? 4 : 3;
    memcpy(out + 20, k->anonce, 32);
    memcpy(out + 52, k->snonce, 32);
    out[n] = 2; out[n + 1] = 35; out[n + 2] = id; out[n + 4] = 16;
    if (lwac_aes_key_wrap(s->kek, gtk, 16, out + n + 13) != 0)
        return 0;
    n += 37;
    if (s->pmf && w->has_igtk) {
        out[n] = 4; out[n + 1] = 33; out[n + 2] = w->igtk_id; out[n + 10] = 16;
        if (lwac_aes_key_wrap(s->kek, w->igtk, 16, out + n + 11) != 0)
            return 0;
        n += 35;
    }
    out[1] = (uint8_t)(n - 2);
    if (lwac_ft_mic(s->kck, s->mac, w->bssid, 6, rsn, rsn_len, mde, sizeof(mde), out, n, rsnx, rsnx_len, mic) != 0)
        return 0;
    memcpy(out + 4, mic, 16);
    return n;
}

/* The 802.11 status to refuse an association with, 0 for none (ZdStationManager.CheckSecurity) */
static uint16_t check_security(struct lwac_app *app, const struct lwac_wlan_auth *w, const uint8_t sta_mac[6],
                               const uint8_t *rsn, size_t len, int has_mde, enum lwac_akm *akm, uint8_t *pmf)
{
    struct lwac_sta_entry *s = sta_find(app, sta_mac);
    size_t p;
    *akm = LWAC_AKM_OPEN;
    if (w->sec == LWAC_SEC_OPEN)
        return 0;
    if (parse_rsn_akm(rsn, len, akm, pmf) != 0 || memcmp(rsn + 4, k_ccmp, 4) != 0 || lw_le16(rsn + 8) != 1 || memcmp(rsn + 10, k_ccmp, 4) != 0)
        return 40;
    if (!akm_allowed(w, *akm))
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

/* The body of an Association Response up to the rates */
static size_t assoc_answer(const struct lwac_wlan_auth *w, uint16_t cap, uint16_t status, uint16_t aid, const uint8_t *rates, size_t rates_len, uint8_t *body)
{
    uint32_t mask = 0;
    size_t p = 0;
    while (p + 2 <= rates_len && p + 2 + rates[p + 1] <= rates_len) {
        mask |= rate_mask(rates + p + 2, rates[p + 1], w->radio);
        p += 2 + (size_t)rates[p + 1];
    }
    lw_put_le16(body, cap);
    lw_put_le16(body + 2, status);
    lw_put_le16(body + 4, (uint16_t)(0xc000 | aid));
    return 6 + (mask ? build_rates_elem(mask, body + 6) : 0);
}

static void refuse_assoc(struct lwac_app *app, const struct lwac_wlan_auth *w, const uint8_t sta_mac[6], int reassoc,
                         uint16_t cap, const uint8_t *rates, size_t rates_len, uint16_t status)
{
    uint8_t body[6 + LWAC_MAX_RATES];
    size_t n = assoc_answer(w, cap, status, 0, rates, rates_len, body);
    send_mgmt_frame(app, w->radio, w->wlan_id, reassoc ? 3 : 1, sta_mac, w->bssid, body, n);
    lwac_log(2, "offline association of ..%02x:%02x:%02x refused with status %u wlan=%u", sta_mac[3], sta_mac[4], sta_mac[5], status, w->wlan_id);
}

/* Unless it is on another network of the AP by now */
static void peer_leave(struct lwac_app *app, const struct lwac_wlan_auth *w, const uint8_t mac[6])
{
    const struct lwac_peer *p = lwac_peer_find(app, mac);
    if (p && w && p->radio == w->radio && p->wlan_id == w->wlan_id)
        peer_remove(app, mac);
}

void lwac_sta_drop(struct lwac_app *app, const struct lwac_wlan_auth *w, struct lwac_sta_entry *s, uint16_t reason)
{
    uint8_t mob[64];
    size_t mob_len = 0;
    if (w && lwac_build_delete_mobile(w, s->mac, s->aid, reason, mob, sizeof(mob), &mob_len) == 0)
        lwac_sb_send_mob_req(app, mob, mob_len);
    peer_leave(app, w, s->mac);
    entry_clear(s);
}

/* The clients that are refused now, or with w all of that network: off the AP. How many they were */
int lwac_sta_send_away(struct lwac_app *app, const struct lwac_wlan_auth *w)
{
    int i, n = 0;
    for (i = 0; i < LWAC_MAX_STAS; i++) {
        struct lwac_sta_entry *s = &app->stas[i];
        const struct lwac_wlan_auth *at = s->state != LWAC_STA_FREE ? lwac_auth_find_id(&app->auth, s->radio, s->wlan_id) : NULL;
        if (!at || (w ? at != w : lwac_auth_admits(&app->auth, at, s->mac)))
            continue;
        lwac_sta_drop(app, at, s, 1);
        lwac_ft_cache_drop_mac(app, s->mac);
        n++;
    }
    if (!w) {
        for (i = 0; i < LWAC_MAX_STAS; i++) {
            const struct lwac_ft_cache *c = &app->ft_cache[i];
            int j;
            if (!c->used)
                continue;
            for (j = 0; j < LWAC_MAX_WLANS; j++) {
                const struct lwac_wlan_auth *at = &app->auth.wlans[j];
                if (at->used && at->ssid_len == c->ssid_len && memcmp(at->ssid, c->ssid, c->ssid_len) == 0 &&
                    !lwac_auth_admits(&app->auth, at, c->mac)) {
                    memset(&app->ft_cache[i], 0, sizeof(app->ft_cache[i]));
                    break;
                }
            }
        }
    }
    for (i = app->peer_top - 1; i >= 0; i--) {
        const struct lwac_peer *p = &app->peers[i];
        const struct lwac_wlan_auth *at = p->used ? lwac_auth_find_id(&app->auth, p->radio, p->wlan_id) : NULL;
        uint8_t mob[64], mac[6];
        size_t len = 0;
        if (!at || (w ? at != w : lwac_auth_admits(&app->auth, at, p->mac)))
            continue;
        memcpy(mac, p->mac, 6);
        if (lwac_build_delete_mobile(at, mac, p->aid, 1, mob, sizeof(mob), &len) == 0)
            lwac_sb_send_mob_req(app, mob, len);
        peer_remove(app, mac);
        n++;
    }
    return n;
}

/* A peer AP reports that a client joined there: keep its FT key for a quick return and evict stale state here. */
void lwac_sta_peer_left(struct lwac_app *app, const uint8_t mac[6], int64_t now_ms)
{
    struct lwac_sta_entry *s = sta_find(app, mac);
    struct lwac_peer *p = lwac_peer_find(app, mac);
    const struct lwac_wlan_auth *w;
    uint8_t mob[64];
    size_t len = 0;
    if (s && s->state != LWAC_STA_JOINED)
        return;
    if (p && now_ms < p->since_ms + 250)
        return;
    if (s && (s->ft_akm == LWAC_AKM_FT_SAE || s->ft_akm == LWAC_AKM_FT_DOT1X) && s->ft_until_ms > now_ms) {
        w = lwac_auth_find_id(&app->auth, s->radio, s->wlan_id);
        if (w && w->has_mdid)
            lwac_ft_cache_put(app, mac, w->mdid, (uint8_t)s->ft_akm, s->vlan, w->ssid, w->ssid_len, s->pmk, s->ft_until_ms);
    }
    if (p) {
        w = lwac_auth_find_id(&app->auth, p->radio, p->wlan_id);
        if (w && lwac_build_delete_mobile(w, mac, p->aid, 3, mob, sizeof(mob), &len) == 0)
            lwac_sb_send_mob_req(app, mob, len);
        lwac_log(2, "ft_peer: evicted client that moved to another AP wlan=%u aid=%u", p->wlan_id, p->aid);
        peer_remove(app, mac);
    }
    if (s)
        entry_leave(s);
}

/* The controller deletes the network: the AP has no client of it any more, and one that comes back does so anew */
void lwac_sta_network_gone(struct lwac_app *app, uint8_t radio, uint16_t wlan_id)
{
    int i;
    for (i = 0; i < LWAC_MAX_STAS; i++)
        if (app->stas[i].state != LWAC_STA_FREE && app->stas[i].radio == radio && app->stas[i].wlan_id == wlan_id)
            entry_clear(&app->stas[i]);
    for (i = app->peer_top - 1; i >= 0; i--)
        if (app->peers[i].used && app->peers[i].radio == radio && app->peers[i].wlan_id == wlan_id) {
            uint8_t mac[6];
            memcpy(mac, app->peers[i].mac, 6);
            peer_remove(app, mac);
        }
}

/* The client has its keys, and the AP has them too */
static void sta_joined(struct lwac_app *app, struct lwac_sta_entry *s)
{
    struct lwac_peer *p = peer_set(app, s->mac, s->radio, s->wlan_id, s->aid);
    const struct lwac_wlan_auth *w = lwac_auth_find_id(&app->auth, s->radio, s->wlan_id);
    s->state = LWAC_STA_JOINED;
    if (!p)
        return;
    p->ours = p->here = 1;
    if (s->akm == LWAC_AKM_OPEN)
        return;
    p->keyed = 1;
    p->akm = s->akm;
    p->pmf = s->pmf;
    p->vlan = s->vlan;
    p->replay = s->replay;
    p->have = s->m3_gen;
    if (w && w->sec == LWAC_SEC_DOT1X) {
        memcpy(p->user, s->user, sizeof(p->user));
        memcpy(p->cls, s->cls, sizeof(p->cls));
    } else if (w && w->sec != LWAC_SEC_SAE && s->akm != LWAC_AKM_SAE && s->akm != LWAC_AKM_FT_SAE) {
        uint8_t h[32];
        lwac_sha256(s->pmk, 32, h);
        memcpy(p->pmk_hash, h, 16);
    }
    memcpy(p->kck, s->kck, 16);
    memcpy(p->kek, s->kek, 16);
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

/* The AP has the client: the rest of its sign-in */
static void associated(struct lwac_app *app, struct lwac_wlan_auth *w, struct lwac_sta_entry *s)
{
    uint8_t mob[768];
    size_t mob_len = 0;
    if (w->sec == LWAC_SEC_DOT1X)
        lwac_eap_start(app, s);
    else if (w->sec != LWAC_SEC_OPEN)
        lwac_sta_start_4way(app, w, s);
    else {
        /* Add Mobile does not set the AP's restriction of a guest */
        if (w->guest) {
            if (lwac_build_restriction(active_profile(app), w, s->mac, mob, sizeof(mob), &mob_len) != 0) {
                lwac_sta_drop(app, w, s, 8);
                return;
            }
            lwac_sb_send_mob_req(app, mob, mob_len);
        }
        sta_joined(app, s);
        lwac_ft_peer_push_left(app, s->mac);
        lwac_log(2, "offline OPEN client joined wlan=%u aid=%u", w->wlan_id, s->aid);
    }
}

/* 200.19 sends no Association Response after the Add Mobile (ZdWireProfile.AnswersAssociations) */
static void answer_assoc(struct lwac_app *app, const struct lwac_wlan_auth *w, struct lwac_sta_entry *s)
{
    if (s->answer_len)
        send_mgmt_frame(app, w->radio, w->wlan_id, s->reassoc ? 3 : 1, s->mac, w->bssid, s->answer, s->answer_len);
    s->answer_len = 0;
}

static void handle_assoc(struct lwac_app *app, struct lwac_wlan_auth *w,
                         const uint8_t sta_mac[6], const uint8_t *body, size_t body_len, int reassoc)
{
    size_t ie_off = reassoc ? 10 : 4, p;
    uint16_t cap, listen_iv;
    uint8_t rates[LWAC_MAX_RATES], ht[LWAC_MAX_HT_CAP], rsn[LWAC_MAX_RSN + 18], ft[LWAC_MAX_FT];
    size_t rates_len = 0, ht_len = 0, rsn_len = 0, ft_len = 0;
    uint8_t wmm = 0, qos = 0, pmf = 0, has_mde = 0, has_rsnx = 0;
    uint8_t mde[5] = { 54, 3, w->mdid[0], w->mdid[1], 0 }, rsnx[3];
    size_t rsnx_len = 0;
    struct lwac_sta_entry *s;
    uint8_t mob[768];
    size_t mob_len = 0;
    enum lwac_akm akm = LWAC_AKM_OPEN;
    uint16_t status;
    struct lwac_ft_wait ftw;
    int moves = 0, answers = active_profile(app) == LWAC_PROF_UL20019;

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
        } else if (id == 48 && 2 + el <= LWAC_MAX_RSN) {
            memcpy(rsn, body + p, 2 + el);
            rsn_len = 2 + el;
        } else if (id == 244 && el) {
            has_rsnx = 1;
        } else if (id == 54 && el == 3) {
            has_mde = memcmp(body + p + 2, w->mdid, 2) == 0;
        } else if (id == 221 && el >= 7 && body[p + 2] == 0x00 && body[p + 3] == 0x50 &&
                   body[p + 4] == 0xf2 && body[p + 5] == 0x02) {
            wmm = 1;
            qos = body[p + 8];
        }
        p += 2 + el;
    }

    s = sta_find(app, sta_mac);
    if (s && s->state == LWAC_STA_ADD && memcmp(s->bssid, w->bssid, 6) == 0)
        return; /* the same once more: the answer is on its way */
    if (reassoc && w->has_mdid && ft_claimed(body + ie_off, body_len - ie_off)) {
        s = sta_find(app, sta_mac);
        if (s && (s->state == LWAC_STA_FT_ADD || s->state == LWAC_STA_FT_KEY) && memcmp(s->bssid, w->bssid, 6) == 0)
            return; /* the same once more: the AP answers it once it has the client */
        moves = 1;
        status = ft_check(app, w, sta_mac, body + ie_off, body_len - ie_off, &ftw, &pmf);
        akm = ftw.akm;
    } else
        status = check_security(app, w, sta_mac, rsn, rsn_len, has_mde, &akm, &pmf);
    if (not_admitted(app, w, sta_mac))
        status = 1;
    if (status) {
        refuse_assoc(app, w, sta_mac, reassoc, cap, rates, rates_len, status);
        return;
    }

    s = sta_alloc(app, sta_mac);
    lwac_eap_free(s);
    if (moves) {
        ft_move(app, w, s, &ftw, pmf);
        rsn_len = rsn_with_pmkid(w->rsn, w->rsn_len, ftw.r1_name, rsn, sizeof(rsn));
        if (has_rsnx)
            rsnx_len = lwac_beacon_rsnx(app, w, rsnx);
        ft_len = ft_response(app, w, s, &ftw, rsn, rsn_len, rsnx, rsnx_len, ft);
        memset(&ftw, 0, sizeof(ftw));
        if (!rsn_len || !ft_len ||
            lwac_build_add_mobile(active_profile(app), w, sta_mac, s->aid, cap, listen_iv, wmm, qos, rates, rates_len, ht, ht_len,
                                  rsn, rsn_len, ft, ft_len, mob, sizeof(mob), &mob_len) != 0) {
            entry_clear(s);
            refuse_assoc(app, w, sta_mac, reassoc, cap, rates, rates_len, 1);
            return;
        }
        if (answers) {
            uint8_t *b = s->answer;
            size_t n = assoc_answer(w, cap, 0, s->aid, rates, rates_len, b);
            memcpy(b + n, rsn, rsn_len); n += rsn_len;
            memcpy(b + n, mde, 5); n += 5;
            memcpy(b + n, ft, ft_len); n += ft_len;
            memcpy(b + n, rsnx, rsnx_len); n += rsnx_len;
            s->answer_len = n;
            s->reassoc = 1;
        }
        s->mob_seq = app->sb.out_seq;
        lwac_sb_send_mob_req(app, mob, mob_len);
        return;
    }
    s->radio = w->radio;
    s->wlan_id = w->wlan_id;
    s->vlan = w->vlan;
    memcpy(s->bssid, w->bssid, 6);
    peer_remove(app, sta_mac);
    s->up_kbps = s->down_kbps = 0;
    if (!s->aid) s->aid = alloc_aid(app);
    s->last_seen_ms = lwac_mono_ms();
    s->sta_rsn_len = (uint8_t)rsn_len;
    if (rsn_len) memcpy(s->sta_rsn, rsn, rsn_len);

    if (w->sec != LWAC_SEC_OPEN) {
        s->akm = handshake_akm(akm);
        s->ft_akm = is_ft(akm) ? akm : LWAC_AKM_OPEN;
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
        s->akm = s->ft_akm = LWAC_AKM_OPEN;
    }

    if (lwac_build_add_mobile(active_profile(app), w, sta_mac, s->aid, cap, listen_iv,
                              wmm, qos, rates, rates_len, ht, ht_len, rsn, is_ft(akm) ? 0 : rsn_len, ft, ft_len,
                              mob, sizeof(mob), &mob_len) != 0) {
        entry_clear(s);
        refuse_assoc(app, w, sta_mac, reassoc, cap, rates, rates_len, 1);
        return;
    }
    s->mob_seq = app->sb.out_seq;
    lwac_sb_send_mob_req(app, mob, mob_len);
    if (!answers) {
        associated(app, w, s);
        return;
    }
    s->answer_len = assoc_answer(w, cap, 0, s->aid, rates, rates_len, s->answer);
    if (is_ft(akm)) {
        memcpy(s->answer + s->answer_len, mde, 5);
        memcpy(s->answer + s->answer_len + 5, ft, ft_len);
        s->answer_len += 5 + ft_len;
    }
    s->reassoc = (uint8_t)reassoc;
    s->state = LWAC_STA_ADD;
    s->next_retry_ms = lwac_mono_ms() + FT_ANSWER_MS;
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

/* An EAPOL-Key message: its length with the header, 0 when it is none */
static size_t key_message(const uint8_t *e, size_t len)
{
    size_t n;
    if (len < 99 || e[1] != 3 || e[4] != 2)
        return 0;
    n = 4 + (size_t)lw_be16(e + 2);
    return n < 99 || n > len || 99 + (size_t)lw_be16(e + 97) > n ? 0 : n;
}

static int mic_ok(enum lwac_akm akm, const uint8_t kck[16], const uint8_t *e, size_t n)
{
    uint8_t mic[16];
    return lwac_wpa_eapol_mic(akm, kck, e, n, mic) == 0 && !differs(mic, e + 81, 16);
}

/* A client's answer to the group keys it was offered; 1 when it is one */
static int group_reply(struct lwac_app *app, const struct lwac_wlan_auth *w, const uint8_t mac[6], const uint8_t *e, size_t len)
{
    struct lwac_peer *p = lwac_peer_find(app, mac);
    size_t n = key_message(e, len);
    uint64_t replay;
    if (!n || !p || !p->offer || !p->tries || p->radio != w->radio || p->wlan_id != w->wlan_id || lw_be16(e + 5) != (0x0300 | eapol_ver(p->akm)))
        return 0;
    replay = lw_be64(e + 9);
    if (replay < p->from || replay > p->replay || !mic_ok(p->akm, p->kck, e, n))
        return 0;
    p->have = p->offer;
    p->offer = 0;
    p->silent = 0;
    return 1;
}

/* An association on its way to the controller */
static void watch_assoc(struct lwac_app *app, const struct lwac_wlan_auth *w, const uint8_t mac[6], const uint8_t *b, size_t len)
{
    struct lwac_watch *k = watch_find(app, mac, w->bssid);
    struct ft_ies e;
    struct fte f;
    int i, oldest = 0;
    for (i = 0; !k && i < LWAC_WATCH; i++) {
        if (!app->watch[i].used)
            k = &app->watch[i];
        else if (app->watch[i].at_ms < app->watch[oldest].at_ms)
            oldest = i;
    }
    if (!k)
        k = &app->watch[oldest];
    memset(k, 0, sizeof(*k));
    if (ft_elements(b, len, &e) != 0 || !e.rsn || parse_rsn_akm(e.rsn, ie_len(e.rsn), &k->akm, &k->pmf) != 0 ||
        (k->akm != LWAC_AKM_PSK && k->akm != LWAC_AKM_PSK_SHA256 && k->akm != LWAC_AKM_FT_PSK))
        return;
    k->used = 1;
    memcpy(k->mac, mac, 6);
    memcpy(k->bssid, w->bssid, 6);
    k->pmf = k->pmf && w->pmf;
    k->vlan = w->vlan;
    k->at_ms = lwac_mono_ms();
    if (k->akm == LWAC_AKM_FT_PSK && w->has_mdid && w->has_pmk && e.fte && fte_parse(e.fte, &f) == 0 && f.count) {
        uint8_t name[16], r1[32], tk[16], mic[16];
        if (lwac_ft_r1(w->pmk, (const uint8_t *)w->ssid, w->ssid_len, w->mdid, app->sb.ac_mac, 6, app->sb.ac_mac, mac, name, r1, name) != 0)
            return;
        lwac_ft_ptk_of_r1(r1, w->bssid, mac, f.anonce, f.snonce, k->kck, k->kek, tk);
        k->ft = k->have_keys = lwac_ft_mic(k->kck, mac, w->bssid, 5, e.rsn, ie_len(e.rsn), e.mde, ie_len(e.mde), e.fte, ie_len(e.fte),
                                           e.rsnxe, ie_len(e.rsnxe), mic) == 0 && !differs(mic, f.mic, 16);
        memset(r1, 0, sizeof(r1));
        memset(tk, 0, sizeof(tk));
    }
}

static void watch_eapol(struct lwac_app *app, const struct lwac_wlan_auth *w, const uint8_t mac[6], const uint8_t *e, size_t len, int down)
{
    struct lwac_watch *k = watch_find(app, mac, w->bssid);
    struct lwac_peer *p = lwac_peer_find(app, mac);
    size_t n = key_message(e, len);
    uint16_t info;
    if (!n)
        return;
    info = (uint16_t)(lw_be16(e + 5) & ~7);
    if (p && (p->radio != w->radio || p->wlan_id != w->wlan_id))
        p = NULL;
    if (down && info == 0x0088) {
        if (p)
            p->keyed = 0;
        if (k) {
            memcpy(k->anonce, e + 17, 32);
            k->have_anonce = 1;
            k->have_keys = k->ft = 0;
        }
    } else if (!down && info == 0x0108 && k && k->have_anonce && !k->have_keys) {
        static struct lwac_sta_entry t;
        memset(&t, 0, sizeof(t));
        memcpy(t.mac, mac, 6);
        memcpy(t.anonce, k->anonce, 32);
        t.akm = k->akm;
        t.vlan = w->vlan;
        if (w->sec == LWAC_SEC_DPSK)
            k->have_keys = try_dpsk_m2(&t, w, app->sb.ac_mac, e, n, e + 17) == 0;
        else if (w->has_pmk) {
            sta_ptk(&t, w, app->sb.ac_mac, w->pmk, e + 17, t.kck, t.kek, t.tk);
            k->have_keys = mic_ok(t.akm, t.kck, e, n);
        }
        if (k->have_keys) {
            memcpy(k->kck, t.kck, 16);
            memcpy(k->kek, t.kek, 16);
            k->vlan = t.vlan;
        }
        memset(&t, 0, sizeof(t));
    } else if (!down && info == 0x0308 && p && k && k->have_keys && mic_ok(k->akm, k->kck, e, n))
        peer_learn(app, p, k, lw_be64(e + 9));
    else if (down && p && p->keyed && lw_be64(e + 9) > p->replay && mic_ok(p->akm, p->kck, e, n)) {
        p->replay = lw_be64(e + 9);
        p->ours = 0; /* the controller gives it its group keys from here on */
    }
}

/* Between a client and the controller: the keys of a sign-in with a password this AP has, and answers to group keys from here */
void lwac_sta_watch(struct lwac_app *app, const uint8_t *dg, size_t len, int down)
{
    const uint8_t *f = dg + LWAC_DATA_HDR_LEN, *mac, *bssid;
    const struct lwac_wlan_auth *w;
    size_t flen, at;
    if (!app->auth.group_rekey_s || len < LWAC_DATA_HDR_LEN + 24 || (dg[0] & 0xc7) != 0 || dg[1] != 0)
        return;
    flen = lw_be16(dg + 2);
    if (flen < 24 || LWAC_DATA_HDR_LEN + flen > len)
        return;
    mac = f + (down ? 4 : 10);
    bssid = f + (down ? 10 : 4);
    w = lwac_auth_find_bssid(&app->auth, bssid);
    if (!w || w->sec == LWAC_SEC_OPEN)
        return;
    if (!down && (f[0] == 0x00 || f[0] == 0x20)) {
        at = f[0] ? 34 : 28;
        if (flen >= at)
            watch_assoc(app, w, mac, f + at, flen - at);
    } else if ((f[0] & 0x4c) == 0x08) {
        at = 24 + ((f[0] & 0x80) ? 4u : 0u);
        if (flen < at + 8 || memcmp(f + at, k_eapol_snap, 8) != 0)
            return;
        if (down || !group_reply(app, w, mac, f + at + 8, flen - at - 8))
            watch_eapol(app, w, mac, f + at + 8, flen - at - 8, down);
    }
}

/* The client's key, with its VLAN and limits */
static int send_key(struct lwac_app *app, const struct lwac_wlan_auth *w, const struct lwac_sta_entry *s)
{
    struct lwac_wlan_auth tmp = *w;
    uint8_t mob[360];
    size_t mob_len = 0;
    if (s->vlan)
        tmp.vlan = s->vlan;
    if (lwac_build_update_mobile_key(active_profile(app), &tmp, s->mac, s->tk, s->up_kbps, s->down_kbps, mob, sizeof(mob), &mob_len) != 0)
        return -1;
    return lwac_sb_send_mob_req(app, mob, mob_len);
}

/* The AP's answer to a Mobile Configure Request: after a fast transition the key goes to a client that it has, and the
 * network the client left ends once it has the key. */
void lwac_sta_mob_answer(struct lwac_app *app, uint8_t seq, const uint8_t *payload, size_t len)
{
    struct lwac_wlan_auth *w, *from;
    struct lwac_sta_entry *s = NULL;
    uint8_t mob[64];
    size_t mob_len = 0;
    int i;
    for (i = 0; i < LWAC_MAX_STAS && !s; i++)
        if ((app->stas[i].state == LWAC_STA_ADD || app->stas[i].state == LWAC_STA_FT_ADD || app->stas[i].state == LWAC_STA_FT_KEY) && app->stas[i].mob_seq == seq)
            s = &app->stas[i];
    if (!s)
        return;
    w = lwac_auth_find_id(&app->auth, s->radio, s->wlan_id);
    if (!w || lwac_result_of(payload, len)) {
        lwac_log(2, "the AP refused a client wlan=%u", s->wlan_id);
        lwac_sta_drop(app, w, s, 1);
        return;
    }
    if (s->state != LWAC_STA_FT_KEY)
        answer_assoc(app, w, s);
    if (s->state == LWAC_STA_ADD) {
        associated(app, w, s);
        return;
    }
    if (s->state == LWAC_STA_FT_ADD) {
        s->state = LWAC_STA_FT_KEY;
        s->mob_seq = app->sb.out_seq;
        send_key(app, w, s);
        return;
    }
    sta_joined(app, s);
    {
        int64_t now = lwac_mono_ms();
        lwac_ft_peer_push_left(app, s->mac);
        if (s->ft_akm == LWAC_AKM_FT_SAE || s->ft_akm == LWAC_AKM_FT_DOT1X) {
            lwac_ft_peer_push_key(app, w, s, now);
            s->ft_push_ms = now + 150;
        }
    }
    lwac_log(2, "offline fast transition OK wlan=%u akm=%d aid=%u", w->wlan_id, (int)s->ft_akm, s->aid);
    from = s->from_set ? lwac_auth_find_id(&app->auth, s->from_radio, s->from_wlan) : NULL;
    s->from_set = 0;
    if (from && lwac_build_delete_mobile(from, s->mac, s->from_aid, 3, mob, sizeof(mob), &mob_len) == 0)
        lwac_sb_send_mob_req(app, mob, mob_len);
}

static void handle_eapol(struct lwac_app *app, struct lwac_wlan_auth *w,
                         const uint8_t sta_mac[6], const uint8_t *eapol, size_t len)
{
    struct lwac_sta_entry *s = sta_find(app, sta_mac);
    uint16_t elen, info, ver, dlen;
    uint64_t replay;
    uint8_t mic[16];

    if (group_reply(app, w, sta_mac, eapol, len))
        return;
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
            if (w->sec != LWAC_SEC_DOT1X)
                lwac_store_refusal(app, w, sta_mac, LWAC_REFUSED_PASSWORD, s->last_seen_ms);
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
        s->last_m3_len = build_m3(app, s, w, s->last_m3);
        if (!s->last_m3_len)
            return;
        s->m3_gen = net_gen(app, w->radio, w->wlan_id);
        s->state = LWAC_STA_M3_SENT;
        s->retries = 0;
        s->next_retry_ms = lwac_mono_ms() + 1000;
        lwac_send_eapol(app, w->radio, w->wlan_id, sta_mac, w->bssid, s->last_m3, s->last_m3_len);
    } else if (s->state == LWAC_STA_M3_SENT) {
        if (info != (0x0308 | ver) || !s->m3_from || replay < s->m3_from)
            return;
        if (lwac_wpa_eapol_mic(s->akm, s->kck, eapol, elen, mic) != 0 ||
            memcmp(mic, eapol + 81, 16) != 0)
            return;
        sta_joined(app, s);
        {
            int64_t now = lwac_mono_ms();
            s->ft_until_ms = now + FT_LIFETIME_MS;
            lwac_ft_peer_push_left(app, s->mac);
            if (s->ft_akm == LWAC_AKM_FT_SAE || s->ft_akm == LWAC_AKM_FT_DOT1X) {
                lwac_ft_peer_push_key(app, w, s, now);
                s->ft_push_ms = now + 150;
            }
        }
        send_key(app, w, s);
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
        else if (subtype == 11 && blen >= 6 && lw_le16(body) == 2 && lw_le16(body + 2) == 1)
            handle_ft_auth(app, w, mac + 10, body + 6, blen - 6);
        else if (subtype == 0)
            handle_assoc(app, w, mac + 10, body, blen, 0);
        else if (subtype == 2)
            handle_assoc(app, w, mac + 10, body, blen, 1);
        else if (subtype == 10 || subtype == 12) {
            struct lwac_sta_entry *s = sta_find(app, mac + 10);
            if (s && memcmp(s->bssid, w->bssid, 6) != 0)
                return; /* it leaves the network it had before */
            peer_leave(app, w, mac + 10);
            if (s) {
                uint8_t mob[64];
                size_t mob_len = 0;
                if (s->aid && lwac_build_delete_mobile(w, s->mac, s->aid, 8, mob, sizeof(mob), &mob_len) == 0)
                    lwac_sb_send_mob_req(app, mob, mob_len);
                entry_leave(s);
            }
        }
    } else if (type == 2 && (subtype & 4) == 0) {
        size_t pay = 24 + ((subtype & 8) ? 4 : 0);
        if (flen >= pay + 8 && memcmp(mac + pay, k_eapol_snap, 8) == 0)
            handle_eapol(app, w, mac + 10, mac + pay + 8, (size_t)flen - pay - 8);
    }
}

/* Reads the settings again. The WPA3 and 802.11r keys kept for a client end with the password they came from. */
int lwac_sta_reload_auth(struct lwac_app *app)
{
    struct { uint8_t bssid[6], ssid_len; char ssid[LWAC_MAX_SSID + 1]; char pass[LWAC_MAX_PASS + 1]; } old[LWAC_MAX_WLANS];
    uint32_t now;
    int i, j, rc;
    for (j = 0; j < LWAC_MAX_WLANS; j++) {
        memcpy(old[j].bssid, app->auth.wlans[j].bssid, 6);
        old[j].ssid_len = app->auth.wlans[j].ssid_len;
        memcpy(old[j].ssid, app->auth.wlans[j].ssid, sizeof(old[j].ssid));
        memcpy(old[j].pass, app->auth.wlans[j].pass, sizeof(old[j].pass));
    }
    now = app->auth.now;
    rc = lwac_auth_load(&app->auth, app->auth_path);
    app->auth.now = now;
    app->times_next_ms = 0;
    for (i = 0; i < LWAC_MAX_STAS; i++) {
        struct lwac_sta_entry *s = &app->stas[i];
        const struct lwac_wlan_auth *w = s->have_sae_pmk || s->ft_akm ? lwac_auth_find_bssid(&app->auth, s->bssid) : NULL;
        int same = 0;
        for (j = 0; w && j < LWAC_MAX_WLANS; j++)
            same |= memcmp(old[j].bssid, s->bssid, 6) == 0 && memcmp(old[j].pass, w->pass, sizeof(old[j].pass)) == 0;
        if (same)
            continue;
        s->have_sae_pmk = s->sae_fresh = 0;
        s->ft_until_ms = 0;
        memset(s->sae_pmk, 0, sizeof(s->sae_pmk));
    }
    for (i = 0; i < LWAC_MAX_STAS; i++) {
        struct lwac_ft_cache *c = &app->ft_cache[i];
        int same = 0;
        if (!c->used)
            continue;
        for (j = 0; j < LWAC_MAX_WLANS && !same; j++) {
            const struct lwac_wlan_auth *w = &app->auth.wlans[j];
            int k;
            if (!w->used || !w->has_mdid || w->ssid_len != c->ssid_len ||
                memcmp(w->ssid, c->ssid, c->ssid_len) != 0 || memcmp(w->mdid, c->mdid, 2) != 0)
                continue;
            for (k = 0; k < LWAC_MAX_WLANS; k++)
                if (old[k].ssid_len == c->ssid_len && memcmp(old[k].ssid, c->ssid, c->ssid_len) == 0 &&
                    memcmp(old[k].pass, w->pass, sizeof(old[k].pass)) == 0)
                    same = 1;
        }
        if (!same)
            memset(c, 0, sizeof(*c));
    }
    memset(app->ft, 0, sizeof(app->ft));
    memset(old, 0, sizeof(old));
    return rc;
}

void lwac_sta_tick(struct lwac_app *app, int64_t now_ms)
{
    int i;
    for (i = 0; i < LWAC_MAX_STAS; i++) {
        struct lwac_sta_entry *s = &app->stas[i];
        struct lwac_wlan_auth *w;
        if (s->state == LWAC_STA_JOINED && s->ft_push_ms && now_ms >= s->ft_push_ms) {
            s->ft_push_ms = 0;
            w = lwac_auth_find_id(&app->auth, s->radio, s->wlan_id);
            if (w)
                lwac_ft_peer_push_key(app, w, s, now_ms);
        }
        if (s->state == LWAC_STA_EAP)
            lwac_eap_tick(app, s, now_ms);
        if ((s->state == LWAC_STA_ADD || s->state == LWAC_STA_FT_ADD || s->state == LWAC_STA_FT_KEY) && now_ms >= s->next_retry_ms)
            lwac_sta_drop(app, lwac_auth_find_id(&app->auth, s->radio, s->wlan_id), s, 1);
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
            s->last_m3_len = build_m3(app, s, w, s->last_m3);
            if (s->last_m3_len)
                lwac_send_eapol(app, w->radio, w->wlan_id, s->mac, w->bssid, s->last_m3, s->last_m3_len);
        }
    }
}

/* ---- Renewal of the group keys (ZdManagedApService.GroupKeys.cs, ZdStationManager.GroupKeys.cs) ---- */

#define GROUP_TRIES      4
#define GROUP_RETRY_MS   1000
#define GROUP_LATER_MS   (600 * 1000LL)      /* when some network could not change */
#define GROUP_SETTLE_MS  3000                /* the controller changes a network's keys one by one */
#define GROUP_ANSWER_MS  5000
#define VK_LEN           (3 + 113)           /* vendor element: ids, radio, wlan id, master, nonce, VLAN key, BSSID, number, key id */
#define VK_MASTER        12
#define VK_NONCE         44
#define VK_VLANKEY       76
#define VK_NUMBER        114
#define VK_GTKID         115

static uint16_t next_gen(struct lwac_app *app)
{
    if (++app->rekey.gen == 0)
        app->rekey.gen = 1;
    return app->rekey.gen;
}

/* What the AP encrypts the broadcasts of a network with */
static void read_group_keys(const struct lwac_app *app, const struct lwac_wlan_auth *w, struct lwac_gkeys *k)
{
    int i;
    memset(k, 0, sizeof(*k));
    k->gtk_id = w->gtk_id;
    memcpy(k->gtk, w->gtk, 16);
    if (w->has_igtk) {
        k->has_igtk = 1;
        k->igtk_id = w->igtk_id;
        memcpy(k->igtk, w->igtk, 16);
    }
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        const struct lwac_vlan_keys *v = &app->cache.vkeys[i];
        /* 9.12.3 and 10.1.2 take them in a WLAN Configure, which has a second element after this one: it goes back with them */
        if (v->used && v->radio == w->radio && v->wlan_id == w->wlan_id && v->len >= VK_LEN && v->len <= sizeof(k->vk) &&
            lw_be16(v->data + 1) == VK_LEN - 3) {
            k->vk_len = v->len;
            memcpy(k->vk, v->data, v->len);
        }
    }
}

static int same_keys(const struct lwac_gkeys *a, const struct lwac_gkeys *b)
{
    return a->gtk_id == b->gtk_id && memcmp(a->gtk, b->gtk, 16) == 0 && a->has_igtk == b->has_igtk && a->igtk_id == b->igtk_id &&
           memcmp(a->igtk, b->igtk, 16) == 0 && a->vk_len == b->vk_len && memcmp(a->vk, b->vk, a->vk_len) == 0;
}

/* ---- The hand-over to the controller that is back ---- */

#define HAND_BYTES    (4 * LWAC_FRAG_CHUNK)
#define HAND_MAX      (3 + 80 + LWAC_MAX_USER + LWAC_MAX_CLASS)   /* a client; a network has 170 */

struct hand { uint8_t m[HAND_BYTES]; size_t n; };

static void hand_flush(struct lwac_app *app, struct hand *h)
{
    if (h->n)
        lwac_nb_send_encrypted(app, LWAC_MSG_STORED, app->nb.seq++, h->m, h->n);
    h->n = 0;
}

static uint8_t *hand_element(struct lwac_app *app, struct hand *h, uint8_t type, size_t len)
{
    uint8_t *e;
    if (h->n + HAND_MAX > sizeof(h->m))
        hand_flush(app, h);
    e = h->m + h->n;
    memset(e, 0, 3 + len);
    e[0] = type;
    lw_put_be16(e + 1, (uint16_t)len);
    h->n += 3 + len;
    return e + 3;
}

/* The AP is getting new group keys */
int lwac_group_changing(const struct lwac_app *app)
{
    int i, n = app->rekey.step != 0;
    for (i = 0; i < LWAC_MAX_WLANS; i++)
        n |= app->nets[i].phase == LWAC_NET_CHANGING;
    return n;
}

/*
 * The networks the AP has. In offline-first mode lwac owns every client sign-in after reconnect too, so no clients are
 * handed over (otherwise ZdStationManager.ProveRestored sends probes on port 12222 that never get answered and kicks them).
 */
void lwac_hand_over(struct lwac_app *app, int64_t now_ms)
{
    static struct hand h;
    struct lwac_sb *sb = &app->sb;
    int i, nets = 0, clients = 0;
    uint8_t *e;
    (void)now_ms;
    if (app->peers_lost || app->replay || sb->radios_off || lwac_group_changing(app)) {
        lwac_log(2, "nothing handed over: %s", app->peers_lost ? "more clients than fit the table" : app->replay || sb->radios_off ? "the AP is being set up" : "the AP did not take new group keys in time");
        return;
    }
    h.n = 0;
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        const struct lwac_wlan_auth *w = sb->applied_wlan_valid[i] ? lwac_auth_find_id(&app->auth, sb->applied_wlan_radio[i], sb->applied_wlan_id[i]) : NULL;
        struct lwac_gkeys k;
        if (!sb->applied_wlan_valid[i])
            continue;
        /* Not in the settings yet, changed right before the controller went: named without keys, and it sets up that one anew */
        if (!w) {
            e = hand_element(app, &h, LWAC_EL_NETWORK, 69);
            e[0] = sb->applied_wlan_radio[i];
            lw_put_be16(e + 1, sb->applied_wlan_id[i]);
            memcpy(e + 3, sb->applied_wlan_plain[i], 32);
            nets++;
            continue;
        }
        read_group_keys(app, w, &k);
        e = hand_element(app, &h, LWAC_EL_NETWORK, k.vk_len ? 167 : 69);
        e[0] = w->radio;
        lw_put_be16(e + 1, w->wlan_id);
        memcpy(e + 3, sb->applied_wlan_plain[i], 32);
        if (w->has_gtk) {
            e[35] = k.gtk_id;
            memcpy(e + 36, k.gtk, 16);
        }
        e[52] = k.has_igtk ? k.igtk_id : 0;
        memcpy(e + 53, k.igtk, 16);
        if (k.vk_len) {
            e[69] = k.vk[VK_NUMBER];
            e[70] = k.vk[VK_GTKID];
            memcpy(e + 71, k.vk + VK_MASTER, 96);
        }
        nets++;
        memset(&k, 0, sizeof(k));
    }
    if (app->radar_heard)
        hand_element(app, &h, LWAC_EL_LISTENS, 0);
    if (app->sb.owed)
        hand_element(app, &h, LWAC_EL_OWED, 0);
    e = hand_element(app, &h, LWAC_EL_HANDED, 3);
    e[0] = (uint8_t)nets;
    lw_put_be16(e + 1, (uint16_t)clients);
    hand_flush(app, &h);
    memset(&h, 0, sizeof(h));
    lwac_log(2, "handed over %d networks and %d clients", nets, clients);
}

static void vlan_gtk(const struct lwac_wlan_auth *w, const uint8_t *vk, uint16_t vlan, uint8_t gtk[16])
{
    lwac_vlan_gtk(vk + VK_MASTER, vk + VK_NONCE, vk + VK_VLANKEY, w->bssid, vlan, gtk);
}

static void set_vlan_gtks(struct lwac_wlan_auth *w, const struct lwac_gkeys *k)
{
    uint16_t i;
    if (!k->vk_len)
        return;
    for (i = 0; i < w->vgtk_count; i++) {
        w->vgtk[i].gtk_id = k->vk[VK_GTKID];
        vlan_gtk(w, k->vk, w->vgtk[i].vlan, w->vgtk[i].gtk);
    }
}

static int peer_of(const struct lwac_peer *p, const struct lwac_net *n)
{
    return p->used && p->radio == n->radio && p->wlan_id == n->wlan_id;
}

/* The network goes on with the keys it has. A client that took the next ones still has these, under the other id. */
static void net_keep(struct lwac_app *app, struct lwac_net *n)
{
    int i;
    for (i = 0; i < app->peer_top; i++)
        if (peer_of(&app->peers[i], n)) {
            app->peers[i].offer = app->peers[i].silent = 0;
            if (app->peers[i].have == n->next_gen)
                app->peers[i].have = n->gen;
        }
    memset(&n->next, 0, sizeof(n->next));
    n->phase = LWAC_NET_IDLE;
}

/* A network with hours has no keys to renew while it is off */
static int keeps_keys(const struct lwac_app *app, const struct lwac_wlan_auth *w)
{
    return w && w->used && w->has_gtk && w->sec != LWAC_SEC_OPEN && (!w->off_at || lwac_replay_has_network(&app->sb, w->radio, w->wlan_id));
}

static void sync_nets(struct lwac_app *app, int64_t now_ms, int loaded)
{
    int i, j;
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        struct lwac_net *n = &app->nets[i];
        const struct lwac_wlan_auth *w = n->used ? lwac_auth_find_id(&app->auth, n->radio, n->wlan_id) : NULL;
        if (!n->used || keeps_keys(app, w))
            continue;
        if (app->rekey.step && app->rekey.net == i)
            app->rekey.step = 0;
        net_keep(app, n);
        memset(n, 0, sizeof(*n));
    }
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        struct lwac_wlan_auth *w = &app->auth.wlans[i];
        struct lwac_net *n;
        struct lwac_gkeys k;
        int fresh;
        if (!keeps_keys(app, w))
            continue;
        n = net_find(app, w->radio, w->wlan_id);
        for (j = 0; !n && j < LWAC_MAX_WLANS; j++)
            if (!app->nets[j].used) {
                n = &app->nets[j];
                n->radio = w->radio;
                n->wlan_id = w->wlan_id;
            }
        if (!n)
            continue;
        read_group_keys(app, w, &k);
        if (loaded) /* the settings have those of the controller's last change */
            set_vlan_gtks(w, &k);
        if (n->used && (n->phase != LWAC_NET_IDLE || same_keys(&n->cur, &k)))
            continue;
        set_vlan_gtks(w, &k);
        fresh = !n->used;
        n->used = 1;
        n->cur = k;
        n->gen = next_gen(app);
        n->vk_number = k.vk[VK_NUMBER];
        n->since_ms = now_ms;
        n->retry_ms = 0;
        for (j = 0; j < app->peer_top; j++)
            if (peer_of(&app->peers[j], n) && (!app->peers[j].ours || fresh))
                app->peers[j].have = n->gen; /* the controller gave them to it */
    }
}

void lwac_group_sync(struct lwac_app *app, int64_t now_ms)
{
    sync_nets(app, now_ms, 1);
}

static void send_group_keys(struct lwac_app *app, struct lwac_peer *p, const struct lwac_wlan_auth *w, const struct lwac_gkeys *k)
{
    static const uint8_t zero[32] = {0};
    enum lwac_profile prof = active_profile(app);
    uint8_t kd[64], wrapped[72], vg[16], m[99 + 72], mic[16], id = k->gtk_id;
    const uint8_t *gtk = k->gtk;
    size_t n, len;
    uint16_t i;
    for (i = 0; k->vk_len && i < w->vgtk_count; i++)
        if (w->vgtk[i].vlan == p->vlan) {
            id = k->vk[VK_GTKID];
            vlan_gtk(w, k->vk, p->vlan, vg);
            gtk = vg;
        }
    n = pad_key_data(kd, put_group_kdes(kd, 0, id, gtk, p->pmf && k->has_igtk, k->igtk_id, k->igtk));
    if (lwac_aes_key_wrap(p->kek, kd, n, wrapped) != 0)
        return;
    len = eapol_start(m, (uint16_t)(0x1380 | eapol_ver(p->akm)), ++p->replay, zero, n + 8);
    memcpy(m + 99, wrapped, n + 8);
    lwac_wpa_eapol_mic(p->akm, p->kck, m, len, mic);
    memcpy(m + 81, mic, 16);
    if (!p->tries)
        p->from = p->replay;
    p->tries++;
    /* 10.1.2 and 9.x encrypt only a frame that says so, and the client drops one in the clear (ZdWireProfile.EncryptsProtectedFramesOnly) */
    send_eapol(app, w->radio, w->wlan_id, p->mac, w->bssid, m, len,
               prof == LWAC_PROF_ZD1012 || prof == LWAC_PROF_ZD9123 || prof == LWAC_PROF_ZD983 || prof == LWAC_PROF_ZD983_EARLY);
}

static void offer(struct lwac_peer *p, uint16_t gen, int64_t now_ms)
{
    p->offer = gen;
    p->tries = 0;
    p->next_ms = now_ms;
}

/* Clients that were asked and have not answered yet get the keys again, up to GROUP_TRIES times */
static int drive_offers(struct lwac_app *app, int64_t now_ms)
{
    int i, open = 0;
    for (i = 0; i < app->peer_top; i++) {
        struct lwac_peer *p = &app->peers[i];
        const struct lwac_net *n;
        const struct lwac_wlan_auth *w;
        if (!p->used || !p->offer)
            continue;
        n = net_find(app, p->radio, p->wlan_id);
        w = lwac_auth_find_id(&app->auth, p->radio, p->wlan_id);
        if (!n || !w || (p->offer != n->gen && p->offer != n->next_gen)) {
            p->offer = 0;
            continue;
        }
        if (now_ms >= p->next_ms) {
            if (p->tries >= GROUP_TRIES) {
                p->offer = 0;
                p->silent = 1;
                continue;
            }
            p->next_ms = now_ms + GROUP_RETRY_MS;
            send_group_keys(app, p, w, p->offer == n->gen ? &n->cur : &n->next);
        }
        open++;
    }
    return open;
}

/* The message with step's key for the AP; 0 when the network has no such key */
static size_t step_message(const struct lwac_app *app, const struct lwac_net *n, const struct lwac_wlan_auth *w, int step, uint8_t *type, uint8_t out[LWAC_MAX_VLAN_KEYS])
{
    static const uint8_t cfg[8] = { 0x00, 0x16, 0x81, 0x68, 0x00, 0x03, 0x01, 0x00 };
    uint8_t v[43];
    int i;
    *type = LWAPP_MSG_WLAN_REQ;
    if (step == 3) {
        for (i = 0; i < LWAC_MAX_WLANS; i++)
            if (app->cache.vkeys[i].used && app->cache.vkeys[i].radio == n->radio && app->cache.vkeys[i].wlan_id == n->wlan_id)
                *type = app->cache.vkeys[i].msg_type;
        memcpy(out, n->next.vk, n->next.vk_len);
        return n->next.vk_len;
    }
    if (step == 1 && !n->next.has_igtk)
        return 0;
    memset(v, 0, sizeof(v));
    v[0] = n->radio;
    lw_put_be16(v + 1, n->wlan_id);
    lw_put_be32(v + 3, step == 1 ? 8 : 4);
    memcpy(v + 7, step == 1 ? n->next.igtk : n->next.gtk, 16);
    memcpy(v + 23, w->ssid, w->ssid_len < 16 ? w->ssid_len : 16);
    v[39] = step == 1 ? n->next.igtk_id : n->next.gtk_id;
    lw_put_be16(v + 41, (uint16_t)((n->radio == 0 ? 0x0421 : 0x0001) | 0x0010));
    i = (int)put_tlv(out, LWAPP_EL_UPD_WLAN, v, sizeof(v));
    return (size_t)i + put_tlv(out + i, LWAPP_EL_VENDOR, cfg, sizeof(cfg));
}

static void end_change(struct lwac_app *app, int64_t now_ms)
{
    struct lwac_rekey *r = &app->rekey;
    struct lwac_net *n = &app->nets[r->net];
    struct lwac_wlan_auth *w = lwac_auth_find_id(&app->auth, n->radio, n->wlan_id);
    struct lwac_gkeys k;
    int i;
    r->step = 0;
    if (!w)
        return; /* sync_nets forgets it */
    read_group_keys(app, w, &k);
    if (same_keys(&k, &n->cur)) {
        n->retry_ms = now_ms + GROUP_LATER_MS;
        r->kept++;
        net_keep(app, n);
        return;
    }
    if (same_keys(&k, &n->next)) {
        n->gen = n->next_gen;
        r->renewed++;
    } else { /* the AP took some of them, or the controller is back with its own */
        n->gen = next_gen(app);
        r->kept++;
    }
    n->cur = k;
    n->since_ms = now_ms;
    net_keep(app, n);
    for (i = 0; i < app->peer_top; i++)
        if (peer_of(&app->peers[i], n) && !app->peers[i].ours)
            app->peers[i].have = n->gen;
}

static void send_step(struct lwac_app *app, int64_t now_ms)
{
    struct lwac_rekey *r = &app->rekey;
    const struct lwac_net *n = &app->nets[r->net];
    const struct lwac_wlan_auth *w = lwac_auth_find_id(&app->auth, n->radio, n->wlan_id);
    uint8_t m[LWAC_MAX_VLAN_KEYS];
    size_t len = 0;
    for (; w && r->step <= 3 && !(len = step_message(app, n, w, r->step, &r->type, m)); r->step++)
        ;
    if (!len) {
        end_change(app, now_ms);
        return;
    }
    if (!r->tries)
        r->seq = app->sb.out_seq++;
    r->tries++;
    r->sent_ms = now_ms;
    lwac_sb_send_encrypted(app, r->type, r->seq, m, len);
}

/* The AP's answer to a new group key; 1 when it is one, which the controller has not asked for */
int lwac_group_answer(struct lwac_app *app, uint8_t msg_type, uint8_t seq, const uint8_t *payload, size_t len)
{
    struct lwac_rekey *r = &app->rekey;
    const struct lwac_net *n = &app->nets[r->net];
    struct lwac_wlan_auth *w;
    uint8_t m[LWAC_MAX_VLAN_KEYS], type;
    size_t mlen;
    if (!r->step || msg_type != r->type + 1 || seq != r->seq)
        return 0;
    w = lwac_auth_find_id(&app->auth, n->radio, n->wlan_id);
    if (!w || lwac_result_of(payload, len)) {
        lwac_log(2, "the AP refused a new group key wlan=%u", n->wlan_id);
        end_change(app, r->sent_ms);
        return 1;
    }
    mlen = step_message(app, n, w, r->step, &type, m);
    if (r->step == 3) {
        lwac_cache_note_vlan_keys(&app->cache, type, m, mlen);
        set_vlan_gtks(w, &n->next);
    } else {
        lwac_sync_wlan_keys(app, n->radio, n->wlan_id, m, mlen);
        lwac_cache_update_wlan_key(&app->cache, n->radio, n->wlan_id, m, mlen, NULL);
    }
    r->step++;
    r->tries = 0;
    send_step(app, r->sent_ms);
    return 1;
}

static void make_next(struct lwac_app *app, struct lwac_net *n)
{
    n->next = n->cur;
    n->next.gtk_id = (uint8_t)(3 - n->cur.gtk_id);
    lwac_rand(n->next.gtk, 16);
    if (n->cur.has_igtk) {
        n->next.igtk_id = (uint8_t)(9 - n->cur.igtk_id);
        lwac_rand(n->next.igtk, 16);
    }
    if (n->cur.vk_len) {
        /* The AP takes keys only under another number than its last. The controller goes on from its own, never near these. */
        uint8_t a = n->vk_number ^ 0x80, b = n->vk_number ^ 0xc0;
        lwac_rand(n->next.vk + VK_MASTER, 96);
        n->next.vk[VK_NUMBER] = n->cur.vk[VK_NUMBER] == a ? b : a;
        n->next.vk[VK_GTKID] = (uint8_t)(3 - n->cur.vk[VK_GTKID]);
    }
    n->next_gen = next_gen(app);
    n->phase = LWAC_NET_ASKING;
}

static void start_renewal(struct lwac_app *app, int64_t now_ms)
{
    int64_t every = (int64_t)app->auth.group_rekey_s * 1000, near = every / 2 < 60000 ? every / 2 : 60000;
    int i, j, due = 0;
    for (i = 0; i < LWAC_MAX_WLANS; i++)
        due |= app->nets[i].used && now_ms - app->nets[i].since_ms >= every && now_ms >= app->nets[i].retry_ms;
    if (!due)
        return;
    app->rekey.renewed = app->rekey.kept = 0;
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        struct lwac_net *n = &app->nets[i];
        const struct lwac_wlan_auth *w;
        int unknown = app->peers_lost;
        if (!n->used || now_ms - n->since_ms < every - near || now_ms < n->retry_ms)
            continue;
        w = lwac_auth_find_id(&app->auth, n->radio, n->wlan_id);
        for (j = 0; j < app->peer_top; j++)
            unknown += peer_of(&app->peers[j], n) && !app->peers[j].keyed;
        if (unknown || !w || (w->vgtk_count && !n->cur.vk_len) || n->cur.gtk_id < 1 || n->cur.gtk_id > 2) {
            /* Without the new key a client would miss every broadcast */
            n->retry_ms = now_ms + GROUP_LATER_MS;
            app->rekey.kept++;
            if (unknown)
                lwac_log(2, "group keys kept wlan=%u radio=%u: %d clients signed in at the controller, with keys only it has", n->wlan_id, n->radio, unknown);
            else
                lwac_log(2, "group keys kept wlan=%u radio=%u: the keys the AP has for it are not known", n->wlan_id, n->radio);
            continue;
        }
        make_next(app, n);
        for (j = 0; j < app->peer_top; j++)
            if (peer_of(&app->peers[j], n)) {
                app->peers[j].silent = 0;
                offer(&app->peers[j], n->next_gen, now_ms);
            }
    }
    drive_offers(app, now_ms);
}

/* All clients answered or had their tries. Where nobody on the AP answered, the fault is not a client's. */
static void end_asking(struct lwac_app *app, int64_t now_ms)
{
    int i, j, answered = 0;
    for (i = 0; i < LWAC_MAX_WLANS; i++)
        for (j = 0; app->nets[i].phase == LWAC_NET_ASKING && j < app->peer_top; j++)
            answered |= peer_of(&app->peers[j], &app->nets[i]) && app->peers[j].have == app->nets[i].next_gen;
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        struct lwac_net *n = &app->nets[i];
        int silent = 0;
        if (n->phase != LWAC_NET_ASKING)
            continue;
        for (j = 0; j < app->peer_top; j++)
            silent += peer_of(&app->peers[j], n) && app->peers[j].silent;
        if (answered || !silent) {
            n->phase = LWAC_NET_CHANGING;
            continue;
        }
        lwac_log(2, "group keys kept wlan=%u radio=%u: no client answered", n->wlan_id, n->radio);
        n->retry_ms = now_ms + GROUP_LATER_MS;
        app->rekey.kept++;
        net_keep(app, n);
    }
}

/* After the change: clients that joined meanwhile or did not answer get the keys once more, and leave when still silent */
static void catch_up(struct lwac_app *app, int64_t now_ms)
{
    int i;
    for (i = app->peer_top - 1; i >= 0; i--) {
        struct lwac_peer *p = &app->peers[i];
        const struct lwac_net *n = p->used && p->keyed && p->ours && !p->offer ? net_find(app, p->radio, p->wlan_id) : NULL;
        const struct lwac_wlan_auth *w;
        struct lwac_sta_entry *s;
        uint8_t mob[64], mac[6];
        size_t mob_len = 0;
        if (!n || n->phase != LWAC_NET_IDLE || p->have == n->gen)
            continue;
        if (!p->silent) {
            offer(p, n->gen, now_ms);
            continue;
        }
        w = lwac_auth_find_id(&app->auth, p->radio, p->wlan_id);
        memcpy(mac, p->mac, 6);
        lwac_log(2, "a client did not take the new group keys wlan=%u: sent away", p->wlan_id);
        if (w && lwac_build_delete_mobile(w, mac, p->aid, 16, mob, sizeof(mob), &mob_len) == 0)
            lwac_sb_send_mob_req(app, mob, mob_len);
        s = sta_find(app, mac);
        if (s && w && s->state == LWAC_STA_JOINED && memcmp(s->bssid, w->bssid, 6) == 0)
            entry_clear(s);
        peer_remove(app, mac);
    }
}

void lwac_group_tick(struct lwac_app *app, int64_t now_ms)
{
    struct lwac_rekey *r = &app->rekey;
    int i, asking = 0, changing = -1, open;
    if (app->sb.state != LWAC_ST_RUN) {
        /* The AP starts anew, without clients */
        memset(app->peers, 0, sizeof(app->peers[0]) * (size_t)app->peer_top);
        app->peer_top = app->peers_lost = 0;
        r->step = 0;
        for (i = 0; i < LWAC_MAX_WLANS; i++)
            net_keep(app, &app->nets[i]);
        return;
    }
    sync_nets(app, now_ms, 0);
    if (!app->auth.group_rekey_s)
        return;
    open = drive_offers(app, now_ms);
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        asking |= app->nets[i].phase == LWAC_NET_ASKING;
        if (changing < 0 && app->nets[i].phase == LWAC_NET_CHANGING)
            changing = i;
    }
    if (r->step) {
        if (now_ms - r->sent_ms < GROUP_ANSWER_MS)
            return;
        if (r->tries < 3)
            send_step(app, now_ms);
        else
            end_change(app, now_ms);
    } else if (changing >= 0) {
        r->net = (uint8_t)changing;
        r->step = 1;
        r->tries = 0;
        send_step(app, now_ms);
    } else if (asking) {
        if (!open)
            end_asking(app, now_ms);
    } else {
        if (r->renewed || r->kept)
            lwac_log(2, "group keys of %u networks renewed, %u kept", r->renewed, r->kept);
        r->renewed = r->kept = 0;
        catch_up(app, now_ms);
        if (!open && !app->replay)
            start_renewal(app, now_ms);
    }
}
