// SPDX-License-Identifier: MIT
/*
 * lwac_store.c - The AP's reports while the controller is away.
 * A ring in memory: the newest report takes the place of the oldest ones. Once the controller is back they are sent to
 * it with their age, oldest first and before any new one, so that it files them at the times they were made.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lwac.h"

#define REC_HDR      13             /* time ms (8), length (4), message type (1) */
#define HAND_WAIT_MS 10000
#define MSG_BYTES    (4 * LWAC_FRAG_CHUNK)
#define TICK_PACKETS 40             /* every TICK_MS: the controller takes some 250 a second from an AP */
#define TICK_MS      200
#define REC_MAX      (64 * 1024)
#define REFUSAL_AGAIN_MS (600 * 1000LL)
#define WORD_SCAN_AP 0x06000005u    /* neighbour networks: large, and of no use later */

static size_t store_size(void)
{
    char line[96];
    unsigned long kb = 0;
    FILE *f = fopen("/proc/meminfo", "r");
    if (f) {
        while (fgets(line, sizeof(line), f))
            if (sscanf(line, "MemTotal: %lu kB", &kb) == 1)
                break;
        fclose(f);
    }
    if (kb < 80 * 1024)
        return 256 * 1024;
    return kb >= 128 * 1024 ? 2 * 1024 * 1024 : (size_t)kb * 1024 / 64;
}

static void ring_put(struct lwac_store *s, const uint8_t *p, size_t n)
{
    size_t at = (s->head + s->used) % s->size, first = s->size - at;
    if (first > n)
        first = n;
    memcpy(s->buf + at, p, first);
    memcpy(s->buf, p + first, n - first);
    s->used += n;
}

static void ring_peek(const struct lwac_store *s, size_t off, uint8_t *p, size_t n)
{
    size_t at = (s->head + off) % s->size, first = s->size - at;
    if (first > n)
        first = n;
    memcpy(p, s->buf + at, first);
    memcpy(p + first, s->buf, n - first);
}

static size_t oldest(const struct lwac_store *s, int64_t *at_ms, uint8_t *type)
{
    uint8_t h[REC_HDR];
    ring_peek(s, 0, h, REC_HDR);
    *at_ms = (int64_t)(((uint64_t)lw_be32(h) << 32) | lw_be32(h + 4));
    *type = h[12];
    return lw_be32(h + 8);
}

static void drop_oldest(struct lwac_store *s)
{
    int64_t at;
    uint8_t type;
    size_t n = REC_HDR + oldest(s, &at, &type);
    s->head = (s->head + n) % s->size;
    s->used -= n;
    s->count--;
}

static void empty(struct lwac_store *s)
{
    free(s->buf);
    s->buf = NULL;
    s->head = s->used = s->count = 0;
}

static int worth_keeping(const uint8_t *p, size_t len)
{
    /* Vendor element: vendor id (4), ids and lengths (6), module word (4) */
    return !(len >= 3 + 14 && p[0] == LWAPP_EL_VENDOR && lw_be32(p + 3 + 10) == WORD_SCAN_AP);
}

static void keep(struct lwac_app *app, uint8_t type, const uint8_t *p, size_t len, int64_t now_ms)
{
    struct lwac_store *s = &app->store;
    uint8_t h[REC_HDR];
    if (len > REC_MAX || !worth_keeping(p, len))
        return;
    if (!s->size)
        s->size = store_size();
    if (!s->buf && !(s->buf = malloc(s->size)))
        return;
    while (s->used + REC_HDR + len > s->size)
        drop_oldest(s);
    lw_put_be32(h, (uint32_t)((uint64_t)now_ms >> 32));
    lw_put_be32(h + 4, (uint32_t)now_ms);
    lw_put_be32(h + 8, (uint32_t)len);
    h[12] = type;
    ring_put(s, h, REC_HDR);
    ring_put(s, p, len);
    s->count++;
}

/* One report of the AP: to the controller, and kept until an answer shows that the controller is still there. */
void lwac_store_report(struct lwac_app *app, uint8_t type, const uint8_t *p, size_t len, int64_t now_ms)
{
    if (app->nb.online && !app->store.sending)
        lwac_nb_send_encrypted(app, type, app->nb.seq++, p, len);
    else if (app->nb.online && !worth_keeping(p, len))
        lwac_nb_send_encrypted(app, type, app->nb.seq++, p, len);
    keep(app, type, p, len, now_ms);
}

/* A client refused while the controller is away, once per client and reason in ten minutes: one with a wrong password tries on. */
void lwac_store_refusal(struct lwac_app *app, const struct lwac_wlan_auth *w, const uint8_t mac[6], enum lwac_refusal why, int64_t now_ms)
{
    struct lwac_refused *r = NULL;
    uint8_t m[3 + 14 + LWAC_MAX_SSID];
    size_t n = w->ssid_len <= LWAC_MAX_SSID ? w->ssid_len : 0;
    int i;
    for (i = 0; i < LWAC_REFUSED; i++) {
        struct lwac_refused *k = &app->refused[i];
        if (k->why == why && memcmp(k->mac, mac, 6) == 0) {
            if (now_ms - k->at_ms < REFUSAL_AGAIN_MS)
                return;
            r = k;
            break;
        }
        if (!r || (r->why && (!k->why || k->at_ms < r->at_ms)))
            r = k;
    }
    r->why = (uint8_t)why;
    memcpy(r->mac, mac, 6);
    r->at_ms = now_ms;
    m[0] = LWAC_EL_REFUSED;
    lw_put_be16(m + 1, (uint16_t)(14 + n));
    memcpy(m + 3, mac, 6);
    memcpy(m + 9, w->bssid, 6);
    m[15] = w->radio;
    m[16] = (uint8_t)why;
    memcpy(m + 17, w->ssid, n);
    keep(app, LWAC_EL_REFUSED, m, 17 + n, now_ms);
    lwac_log(2, "refused %02x:%02x:%02x:%02x:%02x:%02x wlan=%u radio=%u: %s", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], w->wlan_id, w->radio,
             why == LWAC_REFUSED_PASSWORD ? "wrong password" : why == LWAC_REFUSED_BLOCKED ? "blocked" : "not approved");
}

/* The controller answered an echo sent at that time: it has what was sent before. */
void lwac_store_confirmed(struct lwac_app *app, int64_t sent_ms)
{
    struct lwac_store *s = &app->store;
    int64_t at;
    uint8_t type;
    if (s->sending)
        return;
    while (s->count && (oldest(s, &at, &type), at < sent_ms))
        drop_oldest(s);
}

/* The controller is back. */
void lwac_store_begin(struct lwac_app *app)
{
    app->store.state_held = app->store.hand_over = 0;
    app->store.hand_by_ms = 0;
    app->store.sending = app->store.count > 0;
    app->store.next_ms = 0;
    if (app->store.sending)
        lwac_log(2, "sending %lu stored reports (%lu bytes)", (unsigned long)app->store.count, (unsigned long)app->store.used);
}

/*
 * The AP's Change State has the controller set its networks up anew, or go on with those the AP kept: the stored
 * reports are of the time before that, so they go first, and then the hand-over.
 */
void lwac_store_change_state(struct lwac_app *app)
{
    if (!app->nb.online || !app->sb.chg_st_req_len)
        return;
    if (app->store.sending) {
        app->store.state_held = 1;
        return;
    }
    if (app->store.hand_over && lwac_group_changing(app)) {
        /* Which keys the AP has is known once it answered: a second for ten networks */
        int64_t now = lwac_mono_ms();
        if (!app->store.hand_by_ms)
            app->store.hand_by_ms = now + HAND_WAIT_MS;
        if (now < app->store.hand_by_ms) {
            app->store.state_held = 1;
            return;
        }
    }
    if (app->store.hand_over)
        lwac_hand_over(app, lwac_mono_ms());
    app->store.hand_by_ms = 0;
    app->store.hand_over = 0;
    lwac_nb_send_encrypted(app, LWAPP_MSG_CHG_ST_REQ, app->nb.seq++, app->sb.chg_st_req, app->sb.chg_st_req_len);
}

void lwac_store_tick(struct lwac_app *app, int64_t now_ms)
{
    struct lwac_store *s = &app->store;
    size_t packets = 0;
    if (app->nb.online && !s->sending && s->hand_by_ms && s->state_held) {
        s->state_held = 0;
        lwac_store_change_state(app);
    }
    if (!app->nb.online || !s->sending || now_ms < s->next_ms)
        return;
    s->next_ms = now_ms + TICK_MS;
    while (s->count && packets < TICK_PACKETS) {
        uint8_t *m = NULL;
        size_t n = 0;
        /* As many as fill the message; a longer one goes alone */
        while (s->count) {
            int64_t at, age;
            uint8_t type, *more;
            size_t len = oldest(s, &at, &type);
            if (n && n + LWAC_STORED_HDR + len > MSG_BYTES)
                break;
            if (!(more = realloc(m, n + LWAC_STORED_HDR + len)))
                break;
            m = more;
            age = now_ms - at;
            m[n] = LWAC_EL_STORED;
            lw_put_be16(m + n + 1, 5);
            lw_put_be32(m + n + 3, age < 0 ? 0 : age > 0xffffffffLL ? 0xffffffffu : (uint32_t)age);
            m[n + 7] = type;
            ring_peek(s, REC_HDR, m + n + LWAC_STORED_HDR, len);
            n += LWAC_STORED_HDR + len;
            drop_oldest(s);
        }
        if (!n) {
            free(m);
            return;
        }
        lwac_nb_send_encrypted(app, LWAC_MSG_STORED, app->nb.seq++, m, n);
        free(m);
        packets += (n + LWAC_FRAG_CHUNK - 1) / LWAC_FRAG_CHUNK;
    }
    if (s->count)
        return;
    s->sending = 0;
    empty(s);
    /* An empty one ends it */
    lwac_nb_send_encrypted(app, LWAC_MSG_STORED, app->nb.seq++, NULL, 0);
    if (s->state_held) {
        s->state_held = 0;
        lwac_store_change_state(app);
    }
}
