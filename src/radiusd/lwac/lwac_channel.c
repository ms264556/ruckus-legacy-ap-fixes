// SPDX-License-Identifier: MIT
/*
 * lwac_channel.c - The channel each radio is on, from the AP's statistics. A stored configuration names no channel for a radio that
 * chooses its own, and an AP set up with it without the controller would choose again.
 */
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "lwac.h"

#define SETTLED_MS  30000

void lwac_channel_load(struct lwac_app *app)
{
    unsigned c[2];
    FILE *fp = app->channel_path ? fopen(app->channel_path, "r") : NULL;
    if (!fp)
        return;
    if (fscanf(fp, "%u %u", &c[0], &c[1]) == 2 && c[0] < 256 && c[1] < 256) {
        app->channel[0] = (uint8_t)c[0];
        app->channel[1] = (uint8_t)c[1];
    }
    fclose(fp);
}

/* Element 36 of a WTP Event: radio (1), 0, channel (1), 0. Channel 0 is a radio that is off */
void lwac_channel_note(struct lwac_app *app, const uint8_t *p, size_t len, int64_t now_ms)
{
    size_t at, l;
    for (at = 0; at + 3 <= len; at += 3 + l) {
        l = lw_be16(p + at + 1);
        if (at + 3 + l > len)
            return;
        if (p[at] == LWAPP_EL_STATISTICS && l >= 4 && p[at + 3] == 1 && app->radar_open)
            continue;       /* the one it goes back to is kept */
        if (p[at] != LWAPP_EL_STATISTICS || l < 4 || p[at + 3] > 1 || !p[at + 5] || app->channel[p[at + 3]] == p[at + 5])
            continue;
        app->channel[p[at + 3]] = p[at + 5];
        app->channel_at_ms = now_ms;
    }
}

/* Once they have been the same for a while: the flash is not written for each step of a choice */
void lwac_channel_tick(struct lwac_app *app, int64_t now_ms)
{
    char tmp[256];
    FILE *fp;
    int ok;
    if (!app->channel_at_ms || now_ms - app->channel_at_ms < SETTLED_MS)
        return;
    app->channel_at_ms = 0;
    if (!app->channel_path || snprintf(tmp, sizeof(tmp), "%s.tmp", app->channel_path) >= (int)sizeof(tmp) || !(fp = fopen(tmp, "w")))
        return;
    ok = fprintf(fp, "%u %u\n", app->channel[0], app->channel[1]) > 0 && fflush(fp) == 0 && fsync(fileno(fp)) == 0;
    if ((fclose(fp) != 0) | !ok || rename(tmp, app->channel_path) != 0)
        unlink(tmp);
}

/* On 9.x the fixed flag is a byte earlier, and so are the channels the radio may use, 2.4 GHz and then 5 GHz (4 bytes each) */
static int is_9(enum lwac_profile p)
{
    return p == LWAC_PROF_ZD9123 || p == LWAC_PROF_ZD983 || p == LWAC_PROF_ZD983_EARLY;
}

/* The next radio element (8) of a radio that chooses its own channel, its value */
static uint8_t *next_automatic(uint8_t *p, size_t len, enum lwac_profile prof, size_t *at)
{
    while (*at + 3 <= len) {
        uint8_t *v = p + *at + 3;
        size_t l = lw_be16(v - 2);
        if (*at + 3 + l > len)
            return NULL;
        *at += 3 + l;
        if (v[-3] == LWAPP_EL_WLAN_RADIO && l >= 38 && v[0] <= 1 && !v[is_9(prof) ? 2 : 3])
            return v;
    }
    return NULL;
}

static int allowed(const uint8_t *v, uint8_t channel, enum lwac_profile prof)
{
    static const uint8_t five[] = { 36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165 };
    /* Only 10.5.1, 200.15 and 200.19 have a bit for 144 */
    int no144 = is_9(prof) || prof == LWAC_PROF_ZD1012 || prof == LWAC_PROF_ZD1031 || prof == LWAC_PROF_UL2007;
    uint32_t mask = lw_be32(v + (is_9(prof) ? 26 : 27) + 4 * v[0]);
    int bit = -1, i;
    if (v[0] == 0)
        bit = channel - 1;
    else
        for (i = 0; i < (int)sizeof(five); i++)
            if (five[i] == channel && !(no144 && channel == 144))
                bit = i - (no144 && channel > 144);
    return bit >= 0 && bit < 32 && (mask >> bit & 1);
}

/* The 9.12.3 driver of these models fails when it is set to another channel during its wait for radar */
static int fails_on_radar(const struct lwac_app *app, enum lwac_profile prof)
{
    static const char *const models[] = { "zf7341", "zf7343", "zf7351", "zf7363", "zf7761", "zf7762", "zf7942", "zf7962" };
    const uint8_t *p = app->sb.cfg_req;
    size_t at, l, i;
    if (prof != LWAC_PROF_ZD9123)
        return 0;
    for (at = 0; at + 3 <= app->sb.cfg_req_len; at += 3 + l) {
        l = lw_be16(p + at + 1);
        if (at + 3 + l > app->sb.cfg_req_len)
            break;
        if (p[at] == LWAPP_EL_BOARD_DATA && l >= 12) {
            for (i = 0; i < sizeof(models) / sizeof(models[0]); i++)
                if (strncasecmp((const char *)p + at + 7, models[i], 6) == 0)
                    return 1;
            return 0;
        }
    }
    return 1;
}

/* A Configure Response or Update that the AP gets without the controller */
void lwac_channel_keep(const struct lwac_app *app, uint8_t *p, size_t len)
{
    enum lwac_profile prof = app->cache.profile;
    size_t at = 0;
    uint8_t *v;
    if (prof == LWAC_PROF_UL20019)
        return;             /* its element is longer, with other places */
    while ((v = next_automatic(p, len, prof, &at)) != NULL) {
        uint8_t channel = app->channel[v[0]];
        if (!channel || !allowed(v, channel, prof) || (v[0] == 1 && channel >= 52 && fails_on_radar(app, prof)))
            continue;
        v[1] = channel;
    }
}

/* The controller names the present channel, another one after each choice: no change of the configuration */
void lwac_channel_forget(uint8_t *p, size_t len, enum lwac_profile prof)
{
    size_t at = 0;
    uint8_t *v;
    if (prof == LWAC_PROF_UL20019)
        return;
    while ((v = next_automatic(p, len, prof, &at)) != NULL)
        v[1] = 0;
}
