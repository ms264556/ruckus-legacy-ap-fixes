// SPDX-License-Identifier: MIT
/*
 * lwac_times.c - What changes by the clock while the controller is away: devices refused in some hours (a pause, bedtime, a
 * used-up daily limit) and networks that are off in some (a schedule, "off at"). The controller wrote the hours in UTC
 * (made=, times=, refused_at=, off_at= of lwac.conf). What is to be so now follows from the clock alone, so a clock that is
 * put right in either direction needs nothing more.
 */
#include <string.h>

#include "lwac.h"

#define JUMP_MS 2000

/* Off now by its hours */
int lwac_times_off(const struct lwac_app *app, uint8_t radio, uint16_t wid)
{
    int i;
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        const struct lwac_wlan_auth *w = &app->auth.wlans[i];
        if (w->used && w->radio == radio && w->wlan_id == wid)
            return w->off_at && lwac_times_known(&app->auth) && lwac_times_in(&app->auth, w->off_at);
    }
    return 0;
}

/* Nothing of it once the controller has begun to answer: what is so then is handed over to it, and it does the rest */
static int is_ours(const struct lwac_app *app)
{
    return !app->nb.online && (app->nb.state == LWAC_ST_IDLE || app->nb.state == LWAC_ST_DISCOVERY) && app->sb.state == LWAC_ST_RUN &&
           app->sb.keyed && !app->replay && !app->sb.radios_off && !lwac_group_changing(app);
}

void lwac_times_tick(struct lwac_app *app, int64_t now_ms, uint32_t wall)
{
    struct lwac_auth_db *db = &app->auth;
    const struct lwac_wlan_auth *off[LWAC_MAX_WLANS];
    struct lwac_wlan_auth *on[LWAC_MAX_WLANS];
    int64_t base = (int64_t)wall * 1000 - now_ms, moved = base - app->times_base_ms;
    int i, offs = 0, ons = 0, away;
    db->now = wall;
    if (moved > JUMP_MS || moved < -JUMP_MS)
        app->times_next_ms = 0;
    app->times_base_ms = base;
    if (app->nb.online)
        app->times_next_ms = 0;
    if (!db->made || now_ms < app->times_next_ms || !is_ours(app))
        return;
    app->times_next_ms = now_ms + (int64_t)(60 - wall % 60) * 1000;
    if (!lwac_times_known(db))
        return;
    away = lwac_sta_send_away(app, NULL);
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        struct lwac_wlan_auth *w = &db->wlans[i];
        int has, no;
        if (!w->used || !w->off_at)
            continue;
        has = lwac_replay_has_network(&app->sb, w->radio, w->wlan_id);
        no = lwac_times_in(db, w->off_at);
        if (no || has)
            w->opens = 0, w->open_ms = 0;
        if (no && has) {
            away += lwac_sta_send_away(app, w);
            off[offs++] = w;
        } else if (!no && !has && now_ms >= w->open_ms) {
            /* After 1, 2, 3 ... 10 minutes, then every 10: it may have been a moment without memory, or the file may come yet */
            if (w->opens < 10)
                w->opens++;
            w->open_ms = now_ms + (int64_t)w->opens * 60000 - 1000;
            on[ons++] = w;
        }
    }
    if (away || offs || ons)
        lwac_log(2, "by the clock: %d clients sent away, %d networks off, %d on", away, offs, ons);
    if (offs || ons)
        lwac_replay_networks(app, off, offs, on, ons);
}
