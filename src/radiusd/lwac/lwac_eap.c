// SPDX-License-Identifier: MIT
/*
 * lwac_eap.c - 802.1X sign-in while the controller is unreachable: EAP of a client of an enterprise network is passed
 * on to the RADIUS server of the same binary (role radius), which has the accounts, on a loopback address.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "utils/includes.h"
#include "utils/common.h"
#include "utils/wpabuf.h"
#include "radius/radius.h"
#include "lwac.h"

#define EAP_TRANSMISSIONS 5
#define EAP_MAX_STARTS    3
#define RADIUS_TRIES      3

struct lwac_eap {
    uint8_t id;                    /* of the last EAP request sent */
    uint8_t sent, starts, tries;
    uint8_t waiting;               /* for the server; else for the client */
    uint8_t rid;
    uint8_t identity[253];
    size_t identity_len;
    uint8_t state[253];
    size_t state_len;
    int64_t next_ms;
    struct radius_msg *req;
    uint8_t pkt[LWAC_MAX_EAP_PKT];
    size_t pkt_len;
};

void lwac_eap_free(struct lwac_sta_entry *s)
{
    if (!s->eap)
        return;
    if (s->eap->req)
        radius_msg_free(s->eap->req);
    forced_memzero(s->eap, sizeof(*s->eap));
    free(s->eap);
    s->eap = NULL;
}

static void send_eap(struct lwac_app *app, struct lwac_sta_entry *s)
{
    struct lwac_eap *e = s->eap;
    int shift = e->sent > 3 ? 3 : e->sent;
    int wait = 3 << shift;
    lwac_send_eapol(app, s->radio, s->wlan_id, s->mac, s->bssid, e->pkt, e->pkt_len);
    e->sent++;
    e->waiting = 0;
    e->next_ms = lwac_mono_ms() + 1000 * (wait > 20 ? 20 : wait);
}

static int set_eap(struct lwac_eap *e, const uint8_t *eap, size_t len)
{
    if (len < 4 || len + 4 > sizeof(e->pkt))
        return -1;
    e->pkt[0] = 2;
    e->pkt[1] = 0; /* EAP packet */
    lw_put_be16(e->pkt + 2, (uint16_t)len);
    memcpy(e->pkt + 4, eap, len);
    e->pkt_len = len + 4;
    e->id = eap[1];
    e->sent = 0;
    return 0;
}

static void ask_identity(struct lwac_app *app, struct lwac_sta_entry *s)
{
    uint8_t rq[5] = { 1, 0, 0, 5, 1 };
    struct lwac_eap *e = s->eap;
    lwac_rand(rq + 1, 1);
    if (e->req) {
        radius_msg_free(e->req);
        e->req = NULL;
    }
    e->identity_len = e->state_len = 0;
    set_eap(e, rq, sizeof(rq));
    send_eap(app, s);
}

void lwac_eap_start(struct lwac_app *app, struct lwac_sta_entry *s)
{
    lwac_eap_free(s);
    s->eap = calloc(1, sizeof(*s->eap));
    if (!s->eap)
        return;
    s->state = LWAC_STA_EAP;
    ask_identity(app, s);
}

static int radius_open(struct lwac_app *app)
{
    struct sockaddr_in a;
    if (app->radius_fd > 0)
        return 0;
    if (!app->auth.radius_ip_n)
        return -1;
    app->radius_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (app->radius_fd < 0)
        return -1;
    fcntl(app->radius_fd, F_SETFL, O_NONBLOCK);
    fcntl(app->radius_fd, F_SETFD, FD_CLOEXEC);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = app->auth.radius_ip_n;
    a.sin_port = htons(app->auth.radius_port);
    if (connect(app->radius_fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(app->radius_fd);
        app->radius_fd = -1;
        return -1;
    }
    return 0;
}

static void send_radius(struct lwac_app *app, struct lwac_eap *e)
{
    struct wpabuf *b = radius_msg_get_buf(e->req);
    if (app->test_radius_send)
        app->test_radius_send(app->test_ctx, wpabuf_head(b), wpabuf_len(b));
    else if (radius_open(app) == 0 && send(app->radius_fd, wpabuf_head(b), wpabuf_len(b), 0) < 0)
        lwac_log(1, "offline 802.1X: the AP's RADIUS server does not take a request (%d)", errno);
    e->tries++;
    e->waiting = 1;
    e->next_ms = lwac_mono_ms() + 3000;
}

static void ask_radius(struct lwac_app *app, const struct lwac_wlan_auth *w, struct lwac_sta_entry *s,
                       const uint8_t *eap, size_t len)
{
    struct lwac_eap *e = s->eap;
    struct radius_msg *m;
    char t[24 + LWAC_MAX_SSID];
    int n;
    if (e->req)
        radius_msg_free(e->req);
    e->rid = ++app->radius_id;
    e->req = m = radius_msg_new(RADIUS_CODE_ACCESS_REQUEST, e->rid);
    if (!m)
        return;
    radius_msg_make_authenticator(m);
    radius_msg_add_msg_auth(m);
    radius_msg_add_attr(m, RADIUS_ATTR_USER_NAME, e->identity, e->identity_len);
    n = snprintf(t, sizeof(t), "%02X-%02X-%02X-%02X-%02X-%02X:", s->bssid[0], s->bssid[1], s->bssid[2], s->bssid[3], s->bssid[4], s->bssid[5]);
    radius_msg_add_attr(m, RADIUS_ATTR_NAS_IDENTIFIER, (uint8_t *)t, (size_t)n - 1);
    memcpy(t + n, w->ssid, w->ssid_len);
    radius_msg_add_attr(m, RADIUS_ATTR_CALLED_STATION_ID, (uint8_t *)t, (size_t)n + w->ssid_len);
    n = snprintf(t, sizeof(t), "%02X-%02X-%02X-%02X-%02X-%02X", s->mac[0], s->mac[1], s->mac[2], s->mac[3], s->mac[4], s->mac[5]);
    radius_msg_add_attr(m, RADIUS_ATTR_CALLING_STATION_ID, (uint8_t *)t, (size_t)n);
    radius_msg_add_attr_int32(m, RADIUS_ATTR_NAS_PORT_TYPE, RADIUS_NAS_PORT_TYPE_IEEE_802_11);
    radius_msg_add_attr_int32(m, RADIUS_ATTR_FRAMED_MTU, 1400);
    if (e->state_len)
        radius_msg_add_attr(m, RADIUS_ATTR_STATE, e->state, e->state_len);
    if (!radius_msg_add_eap(m, eap, len) ||
        radius_msg_finish(m, (const uint8_t *)app->auth.radius_secret, strlen(app->auth.radius_secret)) < 0) {
        radius_msg_free(m);
        e->req = NULL;
        return;
    }
    e->tries = 0;
    send_radius(app, e);
}

/* An EAP packet or EAPOL-Start of a client that signs in */
void lwac_eap_rx(struct lwac_app *app, const struct lwac_wlan_auth *w, struct lwac_sta_entry *s, const uint8_t *eapol, size_t len)
{
    struct lwac_eap *e = s->eap;
    const uint8_t *eap = eapol + 4;
    size_t n;
    if (!e || len < 4)
        return;
    if (eapol[1] == 1) { /* EAPOL-Start: the first follows the association, where the identity was asked already */
        if (e->identity_len == 0 && !e->waiting) {
            if (e->sent < EAP_TRANSMISSIONS)
                send_eap(app, s);
        } else if (e->starts < EAP_MAX_STARTS) {
            e->starts++;
            ask_identity(app, s);
        }
        return;
    }
    n = lw_be16(eapol + 2);
    if (eapol[1] != 0 || n < 5 || n + 4 > len || eap[0] != 2 || eap[1] != e->id || e->waiting)
        return;
    if (lw_be16(eap + 2) < 5 || lw_be16(eap + 2) > n)
        return;
    n = lw_be16(eap + 2);
    s->last_seen_ms = lwac_mono_ms();
    if (eap[4] == 1) {
        if (n - 5 < 1 || n - 5 > sizeof(e->identity))
            return;
        memcpy(e->identity, eap + 5, n - 5);
        e->identity_len = n - 5;
    }
    if (e->identity_len)
        ask_radius(app, w, s, eap, n);
}

/* Empty when there is none, or it does not fit */
static void text_attr(struct radius_msg *m, uint8_t type, char *out, size_t cap)
{
    uint8_t *v = NULL;
    size_t n = 0;
    memset(out, 0, cap);
    if (radius_msg_get_attr_ptr(m, type, &v, &n, NULL) == 0 && n < cap && !memchr(v, 0, n))
        memcpy(out, v, n);
}

void lwac_eap_from_server(struct lwac_app *app, const uint8_t *buf, size_t len)
{
    const uint8_t *secret = (const uint8_t *)app->auth.radius_secret;
    size_t slen = strlen(app->auth.radius_secret);
    struct lwac_sta_entry *s = NULL;
    struct lwac_wlan_auth *w;
    struct lwac_eap *e;
    struct radius_msg *m;
    struct wpabuf *eap;
    uint8_t code;
    int i;
    if (len < 20)
        return;
    for (i = 0; i < LWAC_MAX_STAS; i++)
        if (app->stas[i].eap && app->stas[i].eap->waiting && app->stas[i].eap->req && app->stas[i].eap->rid == buf[1])
            s = &app->stas[i];
    if (!s)
        return;
    e = s->eap;
    m = radius_msg_parse(buf, len);
    if (!m)
        return;
    if (radius_msg_verify(m, secret, slen, e->req, 1)) {
        radius_msg_free(m);
        return;
    }
    code = radius_msg_get_hdr(m)->code;
    w = lwac_auth_find_id(&app->auth, s->radio, s->wlan_id);
    eap = radius_msg_get_eap(m);
    if (code == RADIUS_CODE_ACCESS_CHALLENGE && eap && w) {
        int n = radius_msg_get_attr(m, RADIUS_ATTR_STATE, e->state, sizeof(e->state));
        e->state_len = n > 0 && (size_t)n <= sizeof(e->state) ? (size_t)n : 0;
        if (set_eap(e, wpabuf_head(eap), wpabuf_len(eap)) == 0)
            send_eap(app, s);
    } else {
        struct radius_ms_mppe_keys *k = code == RADIUS_CODE_ACCESS_ACCEPT ? radius_msg_get_ms_keys(m, e->req, secret, slen) : NULL;
        /* 802.11r's keys come from the second half of EAP's */
        int ft = s->akm == LWAC_AKM_FT_PSK;
        int vlan = 0, ok = w && k && k->recv && k->recv_len >= 32 && (!ft || (k->send && k->send_len >= 32));
        if (ok) {
            memcpy(s->pmk, ft ? k->send : k->recv, 32);
            /* Under which account and as which state of it: the controller goes on with the client only while both are so */
            text_attr(m, RADIUS_ATTR_USER_NAME, s->user, sizeof(s->user));
            text_attr(m, RADIUS_ATTR_CLASS, s->cls, sizeof(s->cls));
            if (radius_msg_get_vlanid(m, &vlan, 0, NULL) > 0 && vlan != w->vlan) {
                /* Another VLAN than the network's only where it has a group key, as the controller does */
                int i;
                for (ok = 0, i = 0; i < w->vgtk_count; i++) ok |= w->vgtk[i].vlan == vlan;
                if (ok) s->vlan = (uint16_t)vlan;
            }
        }
        if (k) {
            if (k->send) bin_clear_free(k->send, k->send_len);
            if (k->recv) bin_clear_free(k->recv, k->recv_len);
            os_free(k);
        }
        if (eap && (ok || code == RADIUS_CODE_ACCESS_REJECT) && set_eap(e, wpabuf_head(eap), wpabuf_len(eap)) == 0)
            lwac_send_eapol(app, s->radio, s->wlan_id, s->mac, s->bssid, e->pkt, e->pkt_len);
        lwac_eap_free(s);
        lwac_log(2, "offline 802.1X %s wlan=%u", ok ? "accepted" : "refused", s->wlan_id);
        if (code == RADIUS_CODE_ACCESS_REJECT)
            lwac_store_refusal(app, w, s->mac, LWAC_REFUSED_PASSWORD, lwac_mono_ms());
        if (ok)
            lwac_sta_start_4way(app, w, s);
        else
            lwac_sta_drop(app, w, s, 23);
    }
    wpabuf_free(eap);
    radius_msg_free(m);
}

void lwac_eap_read(struct lwac_app *app)
{
    uint8_t buf[4096];
    ssize_t n;
    while ((n = recv(app->radius_fd, buf, sizeof(buf), 0)) > 0)
        lwac_eap_from_server(app, buf, (size_t)n);
}

void lwac_eap_tick(struct lwac_app *app, struct lwac_sta_entry *s, int64_t now_ms)
{
    struct lwac_eap *e = s->eap;
    if (!e || now_ms < e->next_ms)
        return;
    if (e->waiting && e->req && e->tries < RADIUS_TRIES)
        send_radius(app, e);
    else if (!e->waiting && e->sent < EAP_TRANSMISSIONS)
        send_eap(app, s);
    else
        lwac_sta_drop(app, lwac_auth_find_id(&app->auth, s->radio, s->wlan_id), s, 23);
}
