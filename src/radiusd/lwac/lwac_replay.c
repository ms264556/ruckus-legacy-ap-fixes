// SPDX-License-Identifier: MIT
/*
 * lwac_replay.c - What an AP that restarts without the controller gets beyond its Configure Response. The controller
 * writes both files: lwac.replay, the messages of a join in their order (type, 2 bytes length, elements), and lwac.sh,
 * the commands that follow a join. Each message goes out after the answer to the one before.
 */
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "lwac.h"

#define REPLAY_MAX      (512 * 1024)
#define ANSWER_MS       15000
#define TRIES           3
#define SCRIPT_RUNS     3
#define SCRIPT_FIRST_MS 10000
#define SCRIPT_NEXT_MS  30000

static void end(struct lwac_app *app)
{
    free(app->replay);
    app->replay = NULL;
    app->script_runs = SCRIPT_RUNS;
    app->script_at_ms = lwac_mono_ms() + SCRIPT_FIRST_MS;
}

static void send_current(struct lwac_app *app)
{
    const uint8_t *m = app->replay + app->replay_at;
    app->replay_tries++;
    app->replay_sent_ms = lwac_mono_ms();
    lwac_sb_send_encrypted(app, m[0], app->replay_seq, m + 3, lw_be16(m + 1));
}

static void next(struct lwac_app *app)
{
    app->replay_tries = 0;
    if (app->replay_at + 3 > app->replay_len ||
        app->replay_at + 3 + lw_be16(app->replay + app->replay_at + 1) > app->replay_len) {
        lwac_log(2, "offline configuration complete");
        end(app);
        return;
    }
    app->replay_seq = app->sb.out_seq++;
    send_current(app);
}

/* 0 when the AP has the controller's file, whose first message is now on its way */
int lwac_replay_start(struct lwac_app *app)
{
    struct stat st;
    FILE *fp;
    size_t at;
    if (!app->replay_path || !(fp = fopen(app->replay_path, "rb")))
        return -1;
    free(app->replay);
    app->replay = NULL;
    if (fstat(fileno(fp), &st) != 0 || st.st_size < 3 || st.st_size > REPLAY_MAX ||
        !(app->replay = malloc((size_t)st.st_size)) || fread(app->replay, 1, (size_t)st.st_size, fp) != (size_t)st.st_size) {
        fclose(fp);
        free(app->replay);
        app->replay = NULL;
        return -1;
    }
    fclose(fp);
    app->replay_len = (size_t)st.st_size;
    for (at = 0; at + 3 <= app->replay_len; at += 3 + (size_t)lw_be16(app->replay + at + 1)) {
        uint8_t *m = app->replay + at;
        if ((m[0] != LWAPP_MSG_CFG_UPD_REQ && m[0] != LWAPP_MSG_WLAN_REQ) || at + 3 + lw_be16(m + 1) > app->replay_len) {
            free(app->replay);
            app->replay = NULL;
            return -1;
        }
        if (m[0] == LWAPP_MSG_CFG_UPD_REQ)
            lwac_patch_sysinfo_keep_ac(m + 3, lw_be16(m + 1), app->cache.profile);
    }
    app->replay_at = 0;
    next(app);
    return 0;
}

/* The AP's answer to a message of the file; 1 when it was one, which the controller has not asked for */
int lwac_replay_answer(struct lwac_app *app, uint8_t msg_type, uint8_t seq)
{
    const uint8_t *m;
    uint16_t len;
    if (!app->replay || seq != app->replay_seq)
        return 0;
    m = app->replay + app->replay_at;
    if (msg_type != m[0] + 1)
        return 0;
    len = lw_be16(m + 1);
    if (m[0] == LWAPP_MSG_WLAN_REQ && len >= 8) {
        uint8_t radio = m[6];
        if (m[3] == LWAPP_EL_ADD_WLAN) {
            uint8_t h[32];
            lwac_sha256(m + 3, len, h);
            lwac_sb_commit_applied_wlan(&app->sb, radio, lw_be16(m + 9), h);
            lwac_sync_wlan_keys(app, radio, lw_be16(m + 9), m + 3, len);
        } else if (m[3] == LWAPP_EL_UPD_WLAN) {
            lwac_sync_wlan_keys(app, radio, lw_be16(m + 7), m + 3, len);
        }
    }
    app->replay_at += 3 + (size_t)len;
    next(app);
    return 1;
}

static void run_script(struct lwac_app *app)
{
    pid_t p;
    if (!app->script_path || access(app->script_path, R_OK) != 0)
        return;
    p = fork();
    if (p == 0) {
        int fd, max = (int)sysconf(_SC_OPEN_MAX);
        if (max < 0 || max > 1024) max = 1024;
        for (fd = 0; fd < max; fd++) close(fd);
        open("/dev/null", O_RDWR);
        if (dup(0) < 0 || dup(0) < 0) _exit(127);
        signal(SIGPIPE, SIG_DFL);
        execl("/bin/sh", "sh", app->script_path, (char *)NULL);
        _exit(127);
    }
    if (p > 0)
        app->script_pid = p;
}

void lwac_replay_tick(struct lwac_app *app, int64_t now_ms)
{
    if (app->script_pid > 0 && waitpid(app->script_pid, NULL, WNOHANG) != 0)
        app->script_pid = 0;
    if (app->replay) {
        if (now_ms - app->replay_sent_ms < ANSWER_MS)
            return;
        if (app->replay_tries < TRIES) {
            send_current(app);
            return;
        }
        lwac_log(1, "no answer to message 0x%02x of the offline configuration", app->replay[app->replay_at]);
        app->replay_at += 3 + (size_t)lw_be16(app->replay + app->replay_at + 1);
        next(app);
        return;
    }
    if (app->script_runs > 0 && now_ms >= app->script_at_ms && app->script_pid <= 0) {
        if (app->nb.online) { /* the controller does it */
            app->script_runs = 0;
            return;
        }
        app->script_runs--;
        app->script_at_ms = now_ms + SCRIPT_NEXT_MS;
        run_script(app);
    }
}
