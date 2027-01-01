// SPDX-License-Identifier: MIT
/*
 * lwac_radar.c - The controller's rule for radar channels in a mesh, for an AP without its controller. meshd has the 5 GHz driver send
 * on a radar channel without listening first, from some 24 s after each start (9.12.3). The AP starts with the settings the controller
 * left for that, without radar channels, and gets its own ones once the driver says that it listens.
 */
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "lwac.h"

#define MESHD_SETS_MS   40000       /* as ZdManagedApService.MeshdSetsCount */
#define RETRY_MS        10000
#define READ_MS         60000
#define HOLD_MS         600000      /* as RadarHold */

/* What the driver said before, and after it was told where that is not 255: from there on it always listens */
static const char READ_AND_SET[] =
    "r() { iwpriv wifi1 get_mute_sta_cnt 2>/dev/null | sed -n 's/.*get_mute_sta_cnt: *\\([0-9]*\\).*/\\1/p'; }; a=$(r); b=$a; "
    "[ -z \"$a\" ] || [ \"$a\" = 255 ] || { rkscli -c 'set v54dfs wifi1 mutestacnt 255' </dev/null >/dev/null 2>&1; sleep 1; b=$(r); }; "
    "echo \"${a:-255} ${b:-255}\" >" LWAC_DEF_RADAR_PATH;

int lwac_radar_holds(const struct lwac_app *app)
{
    return app->auth.radar_count > 0 && !app->radar_heard;
}

/* The settings of the 5 GHz radio in a Configure Response or Update as they are until it listens */
void lwac_radar_open(const struct lwac_app *app, uint8_t *p, size_t len)
{
    size_t at, l;
    int i;
    for (at = 0; at + 3 <= len; at += 3 + l) {
        l = lw_be16(p + at + 1);
        if (at + 3 + l > len)
            return;
        for (i = 0; i < app->auth.radar_count; i++) {
            const struct lwac_radar_part *r = &app->auth.radar[i];
            if (p[at] == r->element && l > 0 && p[at + 3] == 1 && (size_t)r->off + r->len <= l)
                memcpy(p + at + 3 + r->off, r->v, r->len);
        }
    }
}

static void ask(struct lwac_app *app)
{
    pid_t p;
    unlink(LWAC_DEF_RADAR_PATH);
    p = fork();
    if (p == 0) {
        int fd, max = (int)sysconf(_SC_OPEN_MAX);
        if (max < 0 || max > 1024) max = 1024;
        for (fd = 0; fd < max; fd++) close(fd);
        open("/dev/null", O_RDWR);
        if (dup(0) < 0 || dup(0) < 0) _exit(127);
        signal(SIGPIPE, SIG_DFL);
        execl("/bin/sh", "sh", "-c", READ_AND_SET, (char *)NULL);
        _exit(127);
    }
    if (p > 0)
        app->radar_pid = p;
}

void lwac_radar_said(struct lwac_app *app, unsigned was, unsigned is, int64_t now_ms)
{
    if (app->radar_heard && was != 255) {
        lwac_log(1, "the driver no longer listens for radar: off the radar channels");
        app->radar_heard = 0;
        app->radar_from_ms = now_ms + HOLD_MS;
        app->radar_open = lwac_replay_settings(app) == 0;
    } else if (!app->radar_heard && is == 255 && now_ms >= app->radar_from_ms) {
        app->radar_heard = 1;
        lwac_log(2, "the driver listens for radar%s", app->radar_open ? ": radar channels again" : "");
        if (app->radar_open && lwac_replay_settings(app) == 0)
            app->radar_open = 0;
    }
}

void lwac_radar_tick(struct lwac_app *app, int64_t now_ms)
{
    unsigned was = 0, is = 0;
    FILE *fp;
    if (app->radar_pid > 0) {
        if (waitpid(app->radar_pid, NULL, WNOHANG) == 0)
            return;
        app->radar_pid = 0;
        fp = fopen(LWAC_DEF_RADAR_PATH, "r");
        if (fp && fscanf(fp, "%u %u", &was, &is) == 2 && !app->replay)
            lwac_radar_said(app, was, is, now_ms);
        if (fp)
            fclose(fp);
        return;
    }
    /* Offline-first: the AP owns radar listening and channel gating whether or not the controller is reachable */
    if (app->radar_heard && app->radar_open && !app->replay && app->sb.state == LWAC_ST_RUN) {
        if (lwac_replay_settings(app) == 0)
            app->radar_open = 0;
        return;
    }
    if (!app->auth.radar_count || app->replay || app->sb.state != LWAC_ST_RUN || now_ms < MESHD_SETS_MS || now_ms < app->radar_next_ms)
        return;
    app->radar_next_ms = now_ms + (app->radar_heard ? READ_MS : RETRY_MS);
    ask(app);
}
