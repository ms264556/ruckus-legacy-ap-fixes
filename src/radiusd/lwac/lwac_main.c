// SPDX-License-Identifier: MIT
/*
 * lwac_main.c - Entry point, event loop, monotonic clock, CRC32, and logging for the lwac role of rmc-radiusd.
 * Usage: rmc-radiusd lwac [--mode ppp|udp] [--local-ip IP] [--peer-ip IP] [--upstream IP]
 *                         [--cache PATH] [--auth-conf PATH] [--pidfile PATH] [--grace-ms N] [--log-level N]
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "lwac.h"

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload = 0;
static int g_log_level = 2;

static void on_sig(int s) { (void)s; g_stop = 1; }
static void on_hup(int s) { (void)s; g_reload = 1; }

static void load_auth_and_sync_keys(struct lwac_app *app)
{
    int i;
    lwac_sta_reload_auth(app);
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        struct lwac_wlan_blob *wb = &app->cache.wlans[i];
        struct lwac_wlan_auth *w;
        if (!wb->used) continue;
        lwac_sync_wlan_keys(app, wb->radio, wb->wlan_id, wb->data, wb->len);
        w = lwac_auth_find_id(&app->auth, wb->radio, wb->wlan_id);
        if (w && wb->have_gtk) { w->has_gtk = 1; w->gtk_id = wb->gtk_id; memcpy(w->gtk, wb->gtk, 16); }
        if (w && wb->have_igtk) { w->has_igtk = 1; w->igtk_id = wb->igtk_id; memcpy(w->igtk, wb->igtk, 16); }
    }
}

int64_t lwac_mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void lwac_log(int lvl, const char *fmt, ...)
{
    va_list ap;
    if (lvl > g_log_level)
        return;
    fprintf(stderr, "lwac: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

void lwac_rand(uint8_t *buf, size_t len)
{
    int fd = open("/dev/urandom", O_RDONLY);
    size_t got = 0;
    if (fd >= 0) {
        while (got < len) {
            ssize_t n = read(fd, buf + got, len - got);
            if (n <= 0) break;
            got += (size_t)n;
        }
        close(fd);
    }
    while (got < len)
        buf[got++] = (uint8_t)(lwac_mono_ms() & 0xff);
}

uint32_t lwac_crc32(const uint8_t *buf, size_t len)
{
    uint32_t crc = 0xffffffffu;
    size_t i;
    int b;
    for (i = 0; i < len; i++) {
        crc ^= buf[i];
        for (b = 0; b < 8; b++)
            crc = (crc & 1) ? ((crc >> 1) ^ 0xedb88320u) : (crc >> 1);
    }
    return ~crc;
}

static void on_sb_rx(void *ctx, int is_data, const uint8_t *buf, size_t len)
{
    struct lwac_app *app = ctx;
    if (is_data)
        lwac_sb_handle_data(app, buf, len);
    else
        lwac_sb_handle_ctrl(app, buf, len);
}

static void write_pidfile(const char *path)
{
    FILE *fp;
    if (!path) return;
    fp = fopen(path, "w");
    if (fp) {
        fprintf(fp, "%d\n", (int)getpid());
        fclose(fp);
    }
}

static int is_lwac_invocation(int argc, char *argv[])
{
    const char *base;
    if (argc >= 1 && argv[0]) {
        base = strrchr(argv[0], '/');
        base = base ? base + 1 : argv[0];
        if (strcmp(base, "rmc-lwac") == 0)
            return 1;
    }
    if (argc >= 2 && strcmp(argv[1], "lwac") == 0)
        return 2;
    return 0;
}

int rmc_lwac_main(int argc, char *argv[])
{
    int inv = is_lwac_invocation(argc, argv);
    int i;
    const char *pidfile = NULL;
    static struct lwac_app app;
    static uint8_t nb_buf[4096];

    if (!inv)
        return -1;

    memset(&app, 0, sizeof(app));
    app.mode = LWAC_MODE_PPP;
    app.local_ip = LWAC_DEF_LOCAL_IP;
    app.peer_ip = LWAC_DEF_PEER_IP;
    app.cache_path = LWAC_DEF_CACHE_PATH;
    app.auth_path = LWAC_DEF_AUTH_PATH;
    app.replay_path = LWAC_DEF_REPLAY_PATH;
    app.script_path = LWAC_DEF_SCRIPT_PATH;
    app.offline_grace_ms = 5000;
    app.log_level = 2;
    app.nb.fd_ctrl = app.nb.fd_data = -1;

    for (i = inv; i < argc; i++) {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            i++;
            if (strcmp(argv[i], "udp") == 0) {
                app.mode = LWAC_MODE_UDP;
                app.local_ip = LWAC_DEF_UDP_IP;
                app.peer_ip = LWAC_DEF_UDP_IP;
            } else {
                app.mode = LWAC_MODE_PPP;
            }
        } else if (strcmp(argv[i], "--local-ip") == 0 && i + 1 < argc) app.local_ip = argv[++i];
        else if (strcmp(argv[i], "--peer-ip") == 0 && i + 1 < argc) app.peer_ip = argv[++i];
        else if (strcmp(argv[i], "--upstream") == 0 && i + 1 < argc) app.upstream_ip = argv[++i];
        else if (strcmp(argv[i], "--cache") == 0 && i + 1 < argc) app.cache_path = argv[++i];
        else if ((strcmp(argv[i], "--auth-conf") == 0 || strcmp(argv[i], "--auth") == 0) && i + 1 < argc) app.auth_path = argv[++i];
        else if (strcmp(argv[i], "--pidfile") == 0 && i + 1 < argc) pidfile = argv[++i];
        else if (strcmp(argv[i], "--grace-ms") == 0 && i + 1 < argc) app.offline_grace_ms = atoi(argv[++i]);
        else if (strcmp(argv[i], "--log-level") == 0 && i + 1 < argc) app.log_level = atoi(argv[++i]);
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            fprintf(stderr,
                "usage: rmc-radiusd lwac [--mode ppp|udp] [--local-ip IP] [--peer-ip IP] [--upstream IP]\n"
                "                        [--cache PATH] [--auth-conf PATH] [--pidfile PATH] [--grace-ms N] [--log-level N]\n");
            return 0;
        }
    }
    g_log_level = app.log_level;
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGHUP, on_hup);
    signal(SIGPIPE, SIG_IGN);

    lwac_cache_load(&app.cache, app.cache_path);
    load_auth_and_sync_keys(&app);
    if (app.upstream_ip && lwac_nb_open(&app.nb, app.upstream_ip) != 0)
        lwac_log(1, "failed to open upstream sockets for %s; running offline", app.upstream_ip);
    if (lwac_transport_open(&app.tr, app.mode, app.local_ip, app.peer_ip) != 0) {
        lwac_nb_close(&app.nb);
        return 1;
    }
    write_pidfile(pidfile);

    while (!g_stop) {
        struct pollfd fds[5];
        int nfds = 0, idx_rad = -1, idx_sb0 = -1, idx_sb1 = -1, idx_nb0 = -1, idx_nb1 = -1, r;
        int fd;
        fd = lwac_transport_fd(&app.tr, 0);
        if (fd >= 0) { idx_sb0 = nfds; fds[nfds].fd = fd; fds[nfds].events = POLLIN; nfds++; }
        fd = lwac_transport_fd(&app.tr, 1);
        if (fd >= 0) { idx_sb1 = nfds; fds[nfds].fd = fd; fds[nfds].events = POLLIN; nfds++; }
        if (app.nb.fd_ctrl >= 0) { idx_nb0 = nfds; fds[nfds].fd = app.nb.fd_ctrl; fds[nfds].events = POLLIN; nfds++; }
        if (app.nb.fd_data >= 0) { idx_nb1 = nfds; fds[nfds].fd = app.nb.fd_data; fds[nfds].events = POLLIN; nfds++; }

        if (app.radius_fd > 0) { idx_rad = nfds; fds[nfds].fd = app.radius_fd; fds[nfds].events = POLLIN; nfds++; }

        r = poll(fds, (nfds_t)nfds, 250);
        if (g_reload) {
            g_reload = 0;
            load_auth_and_sync_keys(&app);
            lwac_log(2, "reloaded auth config %s", app.auth_path);
        }
        if (r > 0) {
            if (idx_rad >= 0 && fds[idx_rad].revents)
                lwac_eap_read(&app);
            if (idx_sb0 >= 0 && (fds[idx_sb0].revents & POLLIN))
                lwac_transport_read(&app.tr, 0, on_sb_rx, &app);
            if (idx_sb1 >= 0 && (fds[idx_sb1].revents & POLLIN))
                lwac_transport_read(&app.tr, 1, on_sb_rx, &app);
            if (idx_nb0 >= 0 && (fds[idx_nb0].revents & POLLIN)) {
                ssize_t n = recvfrom(app.nb.fd_ctrl, nb_buf, sizeof(nb_buf), 0, NULL, NULL);
                if (n > 0) lwac_nb_handle_ctrl(&app, nb_buf, (size_t)n);
            }
            if (idx_nb1 >= 0 && (fds[idx_nb1].revents & POLLIN)) {
                ssize_t n = recvfrom(app.nb.fd_data, nb_buf, sizeof(nb_buf), 0, NULL, NULL);
                if (n > 0) lwac_nb_handle_data(&app, nb_buf, (size_t)n);
            }
        }
        {
            int64_t now = lwac_mono_ms();
            lwac_replay_tick(&app, now);
            lwac_nb_tick(&app, now);
            lwac_store_tick(&app, now);
            lwac_sta_tick(&app, now);
        }
    }

    lwac_transport_close(&app.tr);
    lwac_nb_close(&app.nb);
    if (pidfile) unlink(pidfile);
    return 0;
}
