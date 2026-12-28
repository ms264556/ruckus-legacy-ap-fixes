// SPDX-License-Identifier: MIT
/*
 * rmc-portal.c - "rmc-radiusd portal": a guest portal served by the AP itself, for guests signing in with a guest pass
 * (or accepting terms) without the controller. For APs whose firmware has none: SCG 2.6, and with --stations
 * ZoneDirector and Unleashed firmware.
 *
 * SCG 2.6. The WISPr hotspot (br_dnat) sends an unauthorised station's TCP 80 to <dnat address>:8090 and lets it reach that
 * address only on 9997 and 9998; wispr_http adds "client_mac: aa:bb:cc:dd:ee:ff" and "uip: a.b.c.d" headers to the
 * redirected request. With the controller pointing the hotspot at the AP's own address:
 *
 *   8090   any request is redirected to http://<address>:9997/login?t=<ticket>. The ticket carries the client's MAC
 *          (from client_mac, or the ARP table for the client's address), its address and an expiry, signed with
 *          HMAC-SHA256 under a key made at start, so a form post cannot name another device.
 *   9997   GET /login shows the form; POST /login checks the ticket (signature, expiry, the poster's address) and the
 *          pass (rmc-guest.c), then authorises the station with hostapd's control command
 *            AUTH mac <mac> proxy 0 u:<uuid> s:<session seconds> uk:<uuid>
 *          sent to each socket in /var/run/hostapd until one answers OK. s: is the pass's remaining time, between 60
 *          and 864000 (hostapd's limits). The pass is recorded (bindings file) only once hostapd has said OK.
 *          With --terms there is no pass: the form is an accept button and the command is AUTH mac <mac> proxy 0 u:guest.
 *
 * ZoneDirector and Unleashed firmware (--stations). The firmware sends the TCP 80 of a guest who is not signed in to
 * 169.254.17.11:9999, an address on the AP. The portal listens there only (--address), in place of the firmware's own
 * program (cpd, which it ends to get the port), and answers only stations of this AP:
 *
 *   9999   the form and everything else, as on 9997 and 8090 above. The client's MAC comes from the AP's station table
 *          (rmc-station.c), which is also where it is signed in, instead of hostapd.
 *
 * That firmware leaves the end of a session to its controller, so the portal keeps the sessions (--sessions file, one
 * "<start> <mac> <until> <pass id or ->" line each) and signs a guest out when the session or the pass ends, when the
 * pass list no longer has the pass usable for the device, and when the guest was away longer than the grace period. A
 * guest with a session whom the AP restricts again (a new association) is signed in again without the form.
 *
 * What a signed-in guest may reach is up to the network's access list on the AP: the --ipv6 files name it, one
 * "<BSSID> <list number>" line each, 190 for the firmware's "allow all", 191 for "deny all". A guest of a network without a
 * line gets no IPv6 and all of IPv4. A changed number reaches the guests who are signed in within a second.
 *
 * ZoneDirector 9.12.3 (--relay beside --stations) has no such address: rmc-relay.c brings the requests there, to a device
 * that is there for the portal alone, and the driver keeps the state of a guest. The --ipv6 files say nothing there: the
 * driver holds back all of a guest's IPv6 before the sign-in and none after it.
 *
 * Plain HTTP only, one process, at most MAX_CONN connections, each closed after one answer or CONN_TIMEOUT_MS.
 *
 * Usage: rmc-radiusd portal --passes <file> --bindings <file> --address <AP IP> [--terms] [--page <file>]
 *                           [--session <minutes>] [--stations --sessions <file> --grace <minutes>
 *                           [--ipv6 <file>]... [--relay]] [--log <file>] [-B] [-P <pidfile>]
 *   --page: line 1 the page's title, percent-encoded, or "-"; line 2 the address a guest goes to after signing in, or
 *           "-" for the page asked for; the rest the terms of use as plain text, or nothing. Read at start.
 *   SIGHUP reloads the pass list (it is also reloaded when the file changes); SIGTERM or SIGINT exits.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "rmc-guest.h"
#include "rmc-nat.h"
#include "rmc-relay.h"

#define REDIRECT_PORT    8090
#define FORM_PORT        9997
#define STATION_PORT     9999
#define HOSTAPD_DIR      "/var/run/hostapd"
#define CPD_PIDFILE      "/var/run/cpd.pid"
#define MAX_CONN         16
#define CONN_TIMEOUT_MS  10000
#define REQ_MAX          4096
#define BODY_MAX         1024
#define PAGE_MAX         34000
#define URL_LEN          256       /* the configured redirect (255 characters), and the longest asked-for page kept */
#define MAX_SESSIONS     4096
#define MAX_IPV6_FILES   2
#define SESSION_CHECK_MS 1000
#define TICKET_SECONDS   3600
#define HOSTAPD_WAIT_MS  1000
#define SESSION_MIN      60
#define SESSION_MAX      864000

struct conn {
    int fd;
    int form;                      /* accepted on the form port */
    struct in_addr peer;
    int64_t deadline_ms;
    size_t len;
    char buf[REQ_MAX + 1];
    char *out;                     /* the answer, once there is one */
    size_t out_len, out_at;
};

struct session {
    uint8_t mac[6];
    char uuid[37];                 /* "-" for accepted terms */
    int64_t start, until;
    int64_t seen_ms;               /* last found in the station table */
    int ended;                     /* to be signed out */
    int list;                      /* the list its device was given, -1 when not known */
};

static struct {
    struct gp_ctx g;
    int terms;
    const char *address;
    const char *hostapd_dir;
    int stations, relay;
    const char *ipv6_files[MAX_IPV6_FILES];
    int nports;
    int ports[2];
    int listen_fd[2];
    int64_t session_s, grace_ms;   /* session_s 0: no limit of its own */
    const char *sessions_path;
    struct session *sessions;
    size_t nsessions;
    char *title, *terms_text;      /* HTML-escaped; terms_text NULL for none */
    char redirect[URL_LEN];
    uint8_t key[32];
    struct conn conns[MAX_CONN];
} P;

/* ---- small helpers ----------------------------------------------------------------------------------------------- */

static int listen_on(int port)
{
    struct sockaddr_in a;
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0), one = 1;

    if (s < 0)
        return -1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    if (P.stations)
        inet_aton(P.address, &a.sin_addr);
    if ((P.relay && setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, GR_DEVICE, sizeof(GR_DEVICE)) != 0) || bind(s, (struct sockaddr *)&a, sizeof(a)) != 0 || listen(s, 16) != 0) {
        int e = errno;

        close(s);
        errno = e;
        return -1;
    }
    return s;
}

/* Ends the firmware's own portal program, which its supervisor starts again within a minute if the port is free. */
static void end_cpd(void)
{
    const char *path = getenv("RMC_PORTAL_CPD_PID");   /* tests */
    char text[32], name[64];
    FILE *f = fopen(path && *path ? path : CPD_PIDFILE, "r");
    long pid = 0;

    if (f) {
        if (fgets(text, sizeof(text), f))
            pid = strtol(text, NULL, 10);
        fclose(f);
    }
    if (pid <= 1)
        return;
    snprintf(name, sizeof(name), "/proc/%ld/stat", pid);
    f = fopen(name, "r");
    if (!f)
        return;
    if (fgets(name, sizeof(name), f) && strstr(name, "(cpd)"))
        kill((pid_t)pid, SIGTERM);
    fclose(f);
}

/*
 * Listens where it does not yet. With --stations that may take a while: at boot the AP has the address only once its
 * networks are up, and its own program may have the port first.
 */
static int listen_all(void)
{
    static int said;
    int i, failed = 0;

    /* The device too is there only once a portal that is still ending has let go of it. */
    if (P.relay && gr_open() != 0) {
        failed = errno;
        if (said != failed)
            gp_log("cannot set up " GR_DEVICE ": %s", strerror(failed));
        said = failed;
        return -1;
    }
    for (i = 0; i < P.nports; i++) {
        if (P.listen_fd[i] >= 0 || (P.listen_fd[i] = listen_on(P.ports[i])) >= 0)
            continue;
        failed = errno;
        if (P.stations && failed == EADDRINUSE)
            end_cpd();
        if (said != failed)
            gp_log("cannot listen on port %d: %s", P.ports[i], strerror(failed));
    }
    if (said && !failed)
        gp_log("listening on port %d", P.ports[P.nports - 1]);
    said = failed;
    return failed ? -1 : 0;
}

static void hex(const uint8_t *b, size_t n, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < n; i++) {
        out[2 * i] = digits[b[i] >> 4];
        out[2 * i + 1] = digits[b[i] & 15];
    }
    out[2 * n] = 0;
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* The value of name in an application/x-www-form-urlencoded string, decoded into out; -1 when absent. */
static int form_value(const char *s, const char *name, char *out, size_t outlen)
{
    size_t nl = strlen(name), n = 0;

    while (s && *s) {
        if (!strncmp(s, name, nl) && s[nl] == '=') {
            for (s += nl + 1; *s && *s != '&' && n + 1 < outlen; s++) {
                if (*s == '+')
                    out[n++] = ' ';
                else if (*s == '%' && hexval(s[1]) >= 0 && hexval(s[2]) >= 0) {
                    out[n++] = (char)(hexval(s[1]) << 4 | hexval(s[2]));
                    s += 2;
                } else
                    out[n++] = *s;
            }
            out[n] = 0;
            return 0;
        }
        s = strchr(s, '&');
        if (s)
            s++;
    }
    return -1;
}

/* A request header's value (case-insensitive name), trimmed, into out; -1 when absent. */
static int header(const char *req, const char *name, char *out, size_t outlen)
{
    size_t nl = strlen(name), n;
    const char *line = strchr(req, '\n');

    while (line && line[1] && line[1] != '\r' && line[1] != '\n') {
        line++;
        if (!strncasecmp(line, name, nl) && line[nl] == ':') {
            const char *v = line + nl + 1, *e;

            while (*v == ' ' || *v == '\t')
                v++;
            for (e = v; *e && *e != '\r' && *e != '\n'; e++)
                ;
            n = (size_t)(e - v) < outlen - 1 ? (size_t)(e - v) : outlen - 1;
            memcpy(out, v, n);
            out[n] = 0;
            return 0;
        }
        line = strchr(line, '\n');
    }
    return -1;
}

/* The MAC the ARP table has for addr (when the guest is on one of the AP's own subnets). */
static int arp_mac(struct in_addr addr, uint8_t mac[6])
{
    FILE *f = fopen("/proc/net/arp", "r");
    char line[256], *field[4], *p;
    int found = -1;

    if (!f)
        return -1;
    /* "IP address  HW type  Flags  HW address  Mask  Device" */
    while (fgets(line, sizeof(line), f)) {
        struct in_addr a;
        int n = 0;

        for (p = line; *p && n < 4; ) {
            while (*p == ' ' || *p == '\t')
                p++;
            if (!*p || *p == '\n')
                break;
            field[n++] = p;
            while (*p && *p != ' ' && *p != '\t' && *p != '\n')
                p++;
            if (*p)
                *p++ = 0;
        }
        if (n == 4 && inet_aton(field[0], &a) && a.s_addr == addr.s_addr && gp_parse_mac(field[3], mac) == 0
            && memcmp(mac, "\0\0\0\0\0\0", 6)) {
            found = 0;
            break;
        }
    }
    fclose(f);
    return found;
}

/* ---- tickets ------------------------------------------------------------------------------------------------------- */

/* <mac 12 hex>-<address 8 hex>-<expiry>-<first 16 bytes of the HMAC, hex> */
static void make_ticket(const uint8_t mac[6], struct in_addr addr, char *out, size_t outlen)
{
    char body[64], m[13], sig[65];
    uint8_t h[32];
    uint32_t a = ntohl(addr.s_addr);

    hex(mac, 6, m);
    snprintf(body, sizeof(body), "%s-%08x-%lld", m, (unsigned)a, (long long)(gp_now() + TICKET_SECONDS));
    gp_hmac_sha256(P.key, sizeof(P.key), (const uint8_t *)body, strlen(body), h);
    hex(h, 16, sig);
    snprintf(out, outlen, "%.63s-%.32s", body, sig);
}

static int check_ticket(const char *t, struct in_addr peer, uint8_t mac[6])
{
    char body[64], sig[65], *end;
    const char *dash = strrchr(t, '-');
    uint8_t h[32];
    unsigned long a;
    long long exp;
    size_t n;
    int i, diff = 0;

    if (!dash || (n = (size_t)(dash - t)) >= sizeof(body) || strlen(dash + 1) != 32)
        return -1;
    memcpy(body, t, n);
    body[n] = 0;
    gp_hmac_sha256(P.key, sizeof(P.key), (const uint8_t *)body, n, h);
    hex(h, 16, sig);
    for (i = 0; i < 32; i++)
        diff |= sig[i] ^ dash[1 + i];
    /* signed by this process, so the layout is make_ticket's */
    if (diff || n < 23 || body[12] != '-' || body[21] != '-' || gp_parse_mac(body, mac))
        return -1;
    a = strtoul(body + 13, &end, 16);
    if (end != body + 21)
        return -1;
    exp = strtoll(body + 22, &end, 10);
    if (*end || a != ntohl(peer.s_addr) || exp < gp_now())
        return -1;
    return 0;
}

/* ---- hostapd ----------------------------------------------------------------------------------------------------- */

/* Sends cmd to every control socket in the hostapd folder until one answers OK; 0 on OK. */
static int hostapd_auth(const char *cmd)
{
    DIR *dir = opendir(P.hostapd_dir);
    struct dirent *e;
    struct sockaddr_un local, to;
    int s = -1, ok = -1;

    if (!dir) {
        gp_log("cannot open %s: %s", P.hostapd_dir, strerror(errno));
        return -1;
    }
    memset(&local, 0, sizeof(local));
    local.sun_family = AF_UNIX;
    snprintf(local.sun_path, sizeof(local.sun_path), "/tmp/rmc-portal-%d", (int)getpid());
    unlink(local.sun_path);
    s = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0 || bind(s, (struct sockaddr *)&local, sizeof(local)) != 0) {
        gp_log("cannot bind %s: %s", local.sun_path, strerror(errno));
        goto out;
    }
    while (ok != 0 && (e = readdir(dir))) {
        char reply[256];
        struct pollfd pfd = { s, POLLIN, 0 };
        ssize_t n;

        if (e->d_name[0] == '.')
            continue;
        memset(&to, 0, sizeof(to));
        to.sun_family = AF_UNIX;
        if ((size_t)snprintf(to.sun_path, sizeof(to.sun_path), "%s/%s", P.hostapd_dir, e->d_name)
            >= sizeof(to.sun_path))
            continue;
        if (sendto(s, cmd, strlen(cmd), MSG_NOSIGNAL, (struct sockaddr *)&to, sizeof(to)) < 0)
            continue;
        while (poll(&pfd, 1, HOSTAPD_WAIT_MS) == 1) {
            struct sockaddr_un from;
            socklen_t flen = sizeof(from);

            n = recvfrom(s, reply, sizeof(reply) - 1, 0, (struct sockaddr *)&from, &flen);
            if (n < 0)
                break;
            reply[n] = 0;
            if (strcmp(from.sun_path, to.sun_path))
                continue;          /* a late answer from an interface tried before */
            if (!strncmp(reply, "OK", 2))
                ok = 0;
            else
                gp_log("%s answered %.40s", e->d_name, reply);
            break;
        }
    }
out:
    if (s >= 0)
        close(s);
    unlink(local.sun_path);
    closedir(dir);
    return ok;
}

/* ---- pages ------------------------------------------------------------------------------------------------------- */

/* s with HTML's special characters escaped, allocated; NULL when out of memory. */
static char *html_escape(const char *s)
{
    char *out = malloc(strlen(s) * 6 + 1), *o = out;

    for (; out && *s; s++) {
        const char *e = *s == '&' ? "&amp;" : *s == '<' ? "&lt;" : *s == '>' ? "&gt;" : *s == '"' ? "&quot;"
                      : *s == '\'' ? "&#39;" : NULL;

        if (e)
            o += sprintf(o, "%s", e);
        else if ((unsigned char)*s >= ' ' || *s == '\n' || *s == '\t')
            *o++ = *s;
    }
    if (out)
        *o = 0;
    return out;
}

/* An http(s) address that is safe in a header and, once escaped, in the page. */
static int safe_url(const char *u)
{
    if (strncmp(u, "http://", 7) && strncmp(u, "https://", 8))
        return 0;
    for (; *u; u++)
        if (*u <= ' ' || *u > '~' || strchr("\"'<>\\^`{|}", *u))
            return 0;
    return 1;
}

static void respond(struct conn *c, const char *status, const char *extra, const char *body)
{
    if (c->out)
        return;
    if (asprintf(&c->out, "HTTP/1.1 %s\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %zu\r\n"
                          "Cache-Control: no-store\r\nConnection: close\r\n%s\r\n%s",
                 status, strlen(body), extra ? extra : "", body) < 0)
        c->out = NULL;
    c->out_len = c->out ? strlen(c->out) : 0;
    c->out_at = 0;
}

static void respond_redirect(struct conn *c, const char *url)
{
    char loc[1100];

    snprintf(loc, sizeof(loc), "Location: %s\r\n", url);
    respond(c, "302 Found", loc, "");
}

#define PAGE_HEAD \
    "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width," \
    "initial-scale=1\"><title>%s</title><style>body{font-family:sans-serif;max-width:24em;margin:3em auto;" \
    "padding:0 1em}input,button{font-size:1.2em;padding:.4em;width:100%%;box-sizing:border-box;margin:.3em 0}" \
    ".e{color:#b00020}.t{white-space:pre-wrap;overflow:auto;max-height:15em;border:1px solid #ccc;padding:.5em}" \
    "</style></head><body><h1>%s</h1>"

/* The form; url is the page the guest asked for, or "". */
static void form_page(struct conn *c, const char *ticket, const char *url, const char *error)
{
    char *body = NULL, *u = html_escape(url);

    if (u && asprintf(&body,
                 PAGE_HEAD "%s%s%s<form method=\"post\" action=\"/login\"><input type=\"hidden\" name=\"t\" value=\"%s\">"
                 "<input type=\"hidden\" name=\"u\" value=\"%s\">%s%s%s%s%s</form></body></html>",
                 P.title, P.title, error ? "<p class=\"e\">" : "", error ? error : "", error ? "</p>" : "", ticket, u,
                 P.terms_text ? "<div class=\"t\">" : "", P.terms_text ? P.terms_text : "", P.terms_text ? "</div>" : "",
                 P.terms || P.terms_text ? "<p>By connecting you accept the terms of use of this network.</p>" : "",
                 P.terms ? "<button type=\"submit\" name=\"accept\" value=\"1\">Accept and connect</button>"
                         : "<label for=\"code\">Guest pass</label><input id=\"code\" name=\"code\" inputmode=\"numeric\""
                           " autocomplete=\"off\" maxlength=\"20\" autofocus><button type=\"submit\">Connect</button>") < 0)
        body = NULL;
    if (body)
        respond(c, "200 OK", NULL, body);
    free(body);
    free(u);
}

static void message_page(struct conn *c, const char *status, const char *text)
{
    char *body;

    if (asprintf(&body, PAGE_HEAD "<p>%s</p></body></html>", P.title, P.title, text) < 0)
        return;
    respond(c, status, NULL, body);
    free(body);
}

static const char *pass_message(int code)
{
    switch (code) {
    case GP_DEVICES: return "This guest pass is already in use on as many devices as it allows.";
    case GP_EXPIRED: return "This guest pass has expired.";
    case GP_REVOKED: return "This guest pass has been disabled.";
    case GP_BUSY:    return "Too many sign-in attempts. Please wait a minute and try again.";
    default:         return "That guest pass is not valid.";
    }
}

/* ---- sessions (--stations) ------------------------------------------------------------------------------------------ */

static int write_session(int fd, const struct session *e)
{
    char line[128], m[18];
    int n;

    gp_format_mac(e->mac, m);
    n = snprintf(line, sizeof(line), "%lld %s %lld %s\n", (long long)e->start, m, (long long)e->until, e->uuid);
    return write(fd, line, (size_t)n) == n ? 0 : -1;
}

static void save_sessions(void)
{
    char tmp[256];
    size_t i;
    int fd, bad = 0;

    snprintf(tmp, sizeof(tmp), "%s.tmp", P.sessions_path);
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    for (i = 0; fd >= 0 && i < P.nsessions; i++)
        if (!P.sessions[i].ended)
            bad |= write_session(fd, &P.sessions[i]);
    if (fd < 0 || close(fd) != 0 || bad || rename(tmp, P.sessions_path) != 0) {
        gp_log("cannot write %s: %s", P.sessions_path, strerror(errno));
        unlink(tmp);
    }
}

/* The station behind a connection to the portal. */
static int station_of(struct in_addr peer, struct gp_station *st)
{
    uint8_t mac[6];

    if (!P.relay)
        return gp_station_by_address(peer, st);
    return gr_guest(peer, mac) || gp_station_by_mac(mac, st) ? -1 : 0;
}

static struct session *find_session(const uint8_t mac[6])
{
    size_t i;

    for (i = 0; i < P.nsessions; i++)
        if (!memcmp(P.sessions[i].mac, mac, 6))
            return &P.sessions[i];
    return NULL;
}

/* The device's session, new or taken over; NULL when there is no room. */
static struct session *put_session(const uint8_t mac[6], const char *uuid, int64_t start, int64_t until)
{
    struct session *e = find_session(mac);

    if (!e) {
        struct session *grown = P.nsessions < MAX_SESSIONS
            ? realloc(P.sessions, (P.nsessions + 1) * sizeof(*grown)) : NULL;

        if (!grown)
            return NULL;
        P.sessions = grown;
        e = &grown[P.nsessions++];
    }
    memset(e, 0, sizeof(*e));
    memcpy(e->mac, mac, 6);
    snprintf(e->uuid, sizeof(e->uuid), "%s", uuid);
    e->start = start;
    e->until = until;
    e->list = -1;
    e->seen_ms = gp_mono_ms();
    return e;
}

static void load_sessions(void)
{
    FILE *f = fopen(P.sessions_path, "r");
    char line[160];

    while (f && fgets(line, sizeof(line), f)) {
        long long start, until;
        char m[18], uuid[37];
        uint8_t mac[6];

        if (sscanf(line, "%lld %17s %lld %36s", &start, m, &until, uuid) == 4 && !gp_parse_mac(m, mac))
            put_session(mac, uuid, start, until);
    }
    if (f)
        fclose(f);
}

/* Why a session is over, or NULL while it holds. */
static const char *session_over(const struct session *e, int here)
{
    int64_t now = gp_now();

    if (now >= e->until)
        return "session over";
    if (strcmp(e->uuid, "-") && P.g.list.loaded) {
        struct gp_pass *p = gp_find_pass(&P.g, e->uuid);

        if (!p || !p->usable || !gp_has_mac(p, e->mac))
            return "pass withdrawn";
        if (p->first_used >= 0 && now >= p->first_used + p->duration)
            return "pass expired";
    }
    return !here && gp_mono_ms() - e->seen_ms >= P.grace_ms ? "away" : NULL;
}

/* The access list for a network's guests; 0 when no file names one. */
static int network_list(const uint8_t bssid[6])
{
    int i, list = 0;

    for (i = 0; i < MAX_IPV6_FILES && !list; i++) {
        FILE *f = P.ipv6_files[i] ? fopen(P.ipv6_files[i], "r") : NULL;
        char line[64], m[18];
        uint8_t mac[6];
        int n;

        while (f && !list && fgets(line, sizeof(line), f))
            if (sscanf(line, "%17s %d", m, &n) == 2 && !gp_parse_mac(m, mac) && !memcmp(mac, bssid, 6) && n > 0 && n < 256)
                list = n;
        if (f)
            fclose(f);
    }
    return list;
}

/* Signs the session's device in with the lists of the network it is on; 0 once the AP has done so. */
static int let_through(struct session *e, struct gp_station *st)
{
    int list = network_list(st->bssid);

    st->list = list;
    if (gp_station_sign(st, 1) != 0)
        return -1;
    e->list = list;
    return 0;
}

/* Signs in whoever's session holds, and out whose is over; a station that cannot be signed out is tried again the next time. */
static void check_sessions(void)
{
    size_t i = 0;
    int changed = 0;

    while (i < P.nsessions) {
        struct session *e = &P.sessions[i];
        struct gp_station st;
        int here = gp_station_by_mac(e->mac, &st) == 0;
        char m[18];

        if (here && !e->ended)
            e->seen_ms = gp_mono_ms();
        if (!e->ended) {
            const char *why = session_over(e, here);

            if (!why) {
                /* The AP restricts a guest again who comes back or whose network it renews. */
                if (here && gp_now() >= e->start && (!st.signed_in || e->list != network_list(st.bssid)))
                    let_through(e, &st);
                i++;
                continue;
            }
            gp_format_mac(e->mac, m);
            gp_log("%s signed out: %s", m, why);
            e->ended = changed = 1;
        }
        if (here && st.signed_in && gp_station_sign(&st, 0) != 0) {
            i++;
            continue;
        }
        *e = P.sessions[--P.nsessions];
    }
    if (changed)
        save_sessions();
}

/* ---- requests ---------------------------------------------------------------------------------------------------- */

/* The page a redirected request asked for, when it is one worth going back to; else "". */
static void asked_for(const struct conn *c, const char *target, char url[URL_LEN])
{
    char host[128];

    url[0] = 0;
    if (header(c->buf, "host", host, sizeof(host)) != 0 || !host[0] || target[0] != '/')
        return;
    if (snprintf(url, URL_LEN, "http://%s%s", host, target) >= URL_LEN || !safe_url(url))
        url[0] = 0;
}

/* Where a guest goes who is signed in: the configured page, the one asked for, or just the news. */
static void connected(struct conn *c, const char *url)
{
    if (P.redirect[0])
        respond_redirect(c, P.redirect);
    else if (url[0] && safe_url(url))
        respond_redirect(c, url);
    else
        message_page(c, "200 OK", "You are connected.");
}

static void redirect(struct conn *c, const char *target)
{
    char v[64], ticket[128], url[URL_LEN], enc[3 * URL_LEN], loc[1024];
    uint8_t mac[6];
    size_t i, n = 0;

    asked_for(c, target, url);
    if (P.stations) {
        struct gp_station st;
        struct session *e;

        if (station_of(c->peer, &st) != 0)
            return;                /* gone since it connected */
        memcpy(mac, st.mac, 6);
        e = find_session(mac);
        if (e && !e->ended && gp_now() >= e->start && !session_over(e, 1) && !st.signed_in && let_through(e, &st) == 0) {
            e->seen_ms = gp_mono_ms();
            connected(c, url);
            return;
        }
        if (st.signed_in) {
            message_page(c, "200 OK", "You are connected.");
            return;
        }
    } else if ((header(c->buf, "client_mac", v, sizeof(v)) != 0 || gp_parse_mac(v, mac) != 0)
               && arp_mac(c->peer, mac) != 0) {
        message_page(c, "200 OK", "This device could not be identified. Please reconnect to the network.");
        return;
    }
    make_ticket(mac, c->peer, ticket, sizeof(ticket));
    for (i = 0; url[i]; i++)
        n += (size_t)sprintf(enc + n, strchr("&%+#=", url[i]) ? "%%%02x" : "%c", url[i]);
    enc[n] = 0;
    /* A link-local address is one many guests have no route to. The firmware sends port 80 of any host here, so the form
     * stays on the host the guest asked for. */
    if (P.stations)
        snprintf(loc, sizeof(loc), "/login?t=%s&u=%s", ticket, enc);
    else
        snprintf(loc, sizeof(loc), "http://%s:%d/login?t=%s&u=%s", P.address, P.ports[P.nports - 1], ticket, enc);
    respond_redirect(c, loc);
}

/* Lets the device through: on the AP's station table, or through hostapd. 0 once the AP has done so. */
static int let_in(struct conn *c, const uint8_t mac[6], const char *uuid, int64_t seconds)
{
    char cmd[160], m[18];

    if (P.stations) {
        struct gp_station st;
        struct session *e;
        int64_t now = gp_now();
        int fd, written;

        if (station_of(c->peer, &st) != 0 || memcmp(st.mac, mac, 6))
            return -1;
        /* The session is on file before the guest is let through: one that is not would never be signed out again if
         * this process ended now. */
        e = put_session(mac, uuid ? uuid : "-", now, now + seconds);
        if (!e)
            return -1;
        fd = open(P.sessions_path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
        written = fd >= 0 && write_session(fd, e) == 0;
        if (!written)
            gp_log("cannot append to %s: %s", P.sessions_path, strerror(errno));
        if (fd >= 0)
            close(fd);
        if (!written || let_through(e, &st) != 0) {
            *e = P.sessions[--P.nsessions];
            save_sessions();
            return -1;
        }
        return 0;
    }
    gp_format_mac(mac, m);
    if (!uuid)
        snprintf(cmd, sizeof(cmd), "AUTH mac %s proxy 0 u:guest", m);
    else
        snprintf(cmd, sizeof(cmd), "AUTH mac %s proxy 0 u:%s s:%lld uk:%s", m, uuid,
                 (long long)(seconds < SESSION_MIN ? SESSION_MIN : seconds), uuid);
    return hostapd_auth(cmd);
}

static void login(struct conn *c, const char *body)
{
    char ticket[128], code[64], m[18], url[URL_LEN];
    uint8_t mac[6];
    int64_t limit = P.session_s && P.session_s < SESSION_MAX ? P.session_s : SESSION_MAX;
    struct gp_decision d;

    if (form_value(body, "t", ticket, sizeof(ticket)) != 0 || check_ticket(ticket, c->peer, mac) != 0) {
        message_page(c, "200 OK", "This sign-in page has expired. Please open any web page to start again.");
        return;
    }
    if (form_value(body, "u", url, sizeof(url)) != 0)
        url[0] = 0;
    gp_format_mac(mac, m);
    if (P.terms) {
        if (let_in(c, mac, NULL, limit) != 0) {
            gp_log("%s accepted the terms but the AP did not let it in", m);
            form_page(c, ticket, url, "Connecting failed. Please try again.");
            return;
        }
        gp_log("%s accepted the terms", m);
        connected(c, url);
        return;
    }
    if (form_value(body, "code", code, sizeof(code)) != 0)
        code[0] = 0;
    gp_reload(&P.g, 0);
    gp_check(&P.g, code, strlen(code), mac, &d);
    if (d.code == GP_OK) {
        int64_t s = d.expiry - gp_now();

        if (let_in(c, mac, d.pass->uuid, s < limit ? s : limit) != 0) {
            gp_log("%s: pass %s accepted but the AP did not let it in", m, d.pass->uuid);
            form_page(c, ticket, url, "Connecting failed. Please try again.");
            return;
        }
        gp_commit(&P.g, mac, &d);
        gp_log("%s signed in with pass %s%s", m, d.pass->uuid,
               d.bind == GP_BIND_FIRST ? " (first use)" : d.bind == GP_BIND_DEVICE ? " (new device)" : "");
        connected(c, url);
        return;
    }
    gp_log("%s refused with %d%s%s", m, d.code, d.pass ? " pass " : "", d.pass ? d.pass->uuid : "");
    form_page(c, ticket, url, pass_message(d.code));
}

/* Handles a complete request; 1 when it is not complete yet. */
static int handle(struct conn *c)
{
    char *end = strstr(c->buf, "\r\n\r\n"), *body, method[8], target[1024], len_text[16];
    size_t hlen, clen = 0, i, j;

    if (!end)
        return c->len >= REQ_MAX ? (message_page(c, "431 Request Header Fields Too Large", "Request too large."), 0)
                                 : 1;
    hlen = (size_t)(end - c->buf) + 4;
    /* "<method> <target> HTTP/1.x" */
    for (i = 0; i < sizeof(method) - 1 && c->buf[i] > ' '; i++)
        method[i] = c->buf[i];
    method[i] = 0;
    for (j = 0; c->buf[i] == ' ' && j < sizeof(target) - 1 && c->buf[i + 1 + j] > ' '; j++)
        target[j] = c->buf[i + 1 + j];
    target[j] = 0;
    if (!i || !j) {
        message_page(c, "400 Bad Request", "Bad request.");
        return 0;
    }
    if (!c->form) {
        redirect(c, target);
        return 0;
    }
    if (!strcmp(method, "POST") && (!P.stations || !strcmp(target, "/login"))) {
        if (header(c->buf, "content-length", len_text, sizeof(len_text)) == 0)
            clen = (size_t)strtoul(len_text, NULL, 10);
        if (clen > BODY_MAX) {
            message_page(c, "413 Payload Too Large", "Request too large.");
            return 0;
        }
        if (c->len < hlen + clen)
            return 1;
        body = c->buf + hlen;
        body[clen] = 0;
        if (!strcmp(target, "/login") || !strncmp(target, "/login?", 7))
            login(c, body);
        else
            message_page(c, "404 Not Found", "Not found.");
        return 0;
    }
    if (!strcmp(method, "GET") && (!strncmp(target, "/login?", 7) || !strcmp(target, "/login") || !strcmp(target, "/"))) {
        char ticket[128], url[URL_LEN];
        uint8_t mac[6];
        const char *q = strchr(target, '?');

        if (q && form_value(q + 1, "t", ticket, sizeof(ticket)) == 0 && check_ticket(ticket, c->peer, mac) == 0) {
            if (form_value(q + 1, "u", url, sizeof(url)) != 0 || !safe_url(url))
                url[0] = 0;
            form_page(c, ticket, url, NULL);
        } else if (P.stations)
            redirect(c, "");
        else
            message_page(c, "200 OK", "Please open any web page to sign in.");
        return 0;
    }
    if (P.stations)
        redirect(c, target);
    else
        message_page(c, "404 Not Found", "Not found.");
    return 0;
}

static void close_conn(struct conn *c)
{
    close(c->fd);
    c->fd = -1;
    free(c->out);
    c->out = NULL;
}

/* Sends what the socket takes of the answer; closes the connection once it is out. */
static void write_conn(struct conn *c)
{
    ssize_t n = c->out ? send(c->fd, c->out + c->out_at, c->out_len - c->out_at, MSG_NOSIGNAL) : 0;

    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return;
    if (n > 0)
        c->out_at += (size_t)n;
    if (n <= 0 || c->out_at == c->out_len)
        close_conn(c);
}

static void accept_on(int which)
{
    struct sockaddr_in a;
    socklen_t alen = sizeof(a);
    int fd, i;

    while ((fd = accept(P.listen_fd[which], (struct sockaddr *)&a, &alen)) >= 0) {
        struct gp_station st;

        if (P.stations && station_of(a.sin_addr, &st) != 0) {
            close(fd);             /* not a station of this AP */
            continue;
        }
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
        for (i = 0; i < MAX_CONN && P.conns[i].fd >= 0; i++)
            ;
        if (i == MAX_CONN) {
            close(fd);
            continue;
        }
        P.conns[i].fd = fd;
        P.conns[i].form = which == P.nports - 1;
        P.conns[i].out = NULL;
        P.conns[i].peer = a.sin_addr;
        P.conns[i].len = 0;
        P.conns[i].buf[0] = 0;
        P.conns[i].deadline_ms = gp_mono_ms() + CONN_TIMEOUT_MS;
        alen = sizeof(a);
    }
}

static void read_conn(struct conn *c)
{
    ssize_t n = recv(c->fd, c->buf + c->len, REQ_MAX - c->len, 0);

    if (n <= 0) {
        if (n == 0 || (errno != EAGAIN && errno != EINTR))
            close_conn(c);
        return;
    }
    c->len += (size_t)n;
    c->buf[c->len] = 0;
    if (memchr(c->buf, 0, c->len)) {
        message_page(c, "400 Bad Request", "Bad request.");
        write_conn(c);
        return;
    }
    if (handle(c) == 0 || c->len >= REQ_MAX)
        write_conn(c);
}

static void usage(void)
{
    fprintf(stderr, "usage: rmc-radiusd portal --passes <file> --bindings <file> --address <AP IP> [--terms]"
                    " [--page <file>] [--session <minutes>] [--stations --sessions <file> --grace <minutes> [--relay]]"
                    " [--log <file>] [-B] [-P <pidfile>]\n");
}

/* The --page file (see the top); without one the page has its own heading and no terms text. */
static int load_page(const char *path)
{
    static char buf[PAGE_MAX + 1];
    char title[256], *url, *terms;
    FILE *f = path ? fopen(path, "r") : NULL;
    size_t n = f ? fread(buf, 1, PAGE_MAX, f) : 0;

    if (f)
        fclose(f);
    else if (path)
        return -1;
    buf[n] = 0;
    P.title = html_escape("Guest access");
    url = strchr(buf, '\n');
    if (!url)
        return P.title ? 0 : -1;
    *url++ = 0;
    if (strcmp(buf, "-") && strlen(buf) < 3 * 64 * 4) {
        char field[3 * 64 * 4 + 8] = "t=";

        strcat(field, buf);
        if (form_value(field, "t", title, sizeof(title)) == 0 && title[0]) {
            free(P.title);
            P.title = html_escape(title);
        }
    }
    terms = strchr(url, '\n');
    if (terms)
        *terms++ = 0;
    if (strcmp(url, "-") && strlen(url) < sizeof(P.redirect) && safe_url(url))
        strcpy(P.redirect, url);
    if (terms && *terms)
        P.terms_text = html_escape(terms);
    return P.title && (!terms || !*terms || P.terms_text) ? 0 : -1;
}

/* A number of minutes, 0..14400; -1 when it is none. */
static int minutes(const char *s)
{
    char *end;
    long v = strtol(s, &end, 10);

    return !*s || *end || v < 0 || v > 14400 ? -1 : (int)v;
}

static volatile pid_t kept;

static void pass_on(int sig)
{
    if (sig != SIGHUP)
        gp_stop = 1;
    if (kept > 0)
        kill(kept, sig);
}

/*
 * Starts the portal again whenever it ends by itself, for --stations: nothing else on the AP would sign a guest out whose
 * session is over. Returns in the portal's own process; the one that keeps it exits here, with it or when told to.
 */
static void keep_running(void)
{
    static const int sigs[] = { SIGHUP, SIGTERM, SIGINT };
    struct sigaction sa;
    sigset_t held, before;
    size_t i;

    memset(&sa, 0, sizeof(sa));
    sigemptyset(&held);
    for (i = 0; i < 3; i++)
        sigaddset(&held, sigs[i]);
    sigprocmask(SIG_BLOCK, &held, &before);
    sa.sa_handler = pass_on;
    for (i = 0; i < 3; i++)
        sigaction(sigs[i], &sa, NULL);
    for (;;) {
        pid_t keeper = getpid();
        int status = 0;

        kept = gp_stop ? -1 : fork();
        if (kept == 0) {
            /* Without its keeper it ends too, so that a new pair finds the port free. */
            prctl(PR_SET_PDEATHSIG, SIGTERM);
            if (getppid() != keeper)
                _exit(0);
            gp_signals();
            sigprocmask(SIG_SETMASK, &before, NULL);
            return;
        }
        sigprocmask(SIG_SETMASK, &before, NULL);
        if (kept > 0)
            while (waitpid(kept, &status, 0) < 0 && errno == EINTR)
                ;
        kept = 0;
        if (gp_stop || (WIFEXITED(status) && WEXITSTATUS(status)))
            _exit(gp_stop ? 0 : WEXITSTATUS(status));
        gp_log("ended by itself, started again");
        sleep(1);
        sigprocmask(SIG_BLOCK, &held, NULL);
    }
}

int rmc_portal_main(int argc, char *argv[])
{
    const char *passes = NULL, *bindings = NULL, *log = NULL, *pidfile = NULL, *page = NULL, *env;
    struct pollfd pfd[2 + MAX_CONN + GR_FDS];
    int map[2 + MAX_CONN];
    int i, daemon = 0, session = 0, grace = -1, nipv6 = 0;
    int64_t next_tick = 0, next_check = 0;
    struct in_addr check;

    for (i = 1; i < argc; i++) {
        const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;

        if (!strcmp(a, "-B")) { daemon = 1; continue; }
        if (!strcmp(a, "--terms")) { P.terms = 1; continue; }
        if (!strcmp(a, "--stations")) { P.stations = 1; continue; }
        if (!strcmp(a, "--relay")) { P.relay = gp_old_driver = 1; continue; }
        if (!v) { usage(); return 2; }
        if (!strcmp(a, "--passes")) passes = v;
        else if (!strcmp(a, "--bindings")) bindings = v;
        else if (!strcmp(a, "--address")) P.address = v;
        else if (!strcmp(a, "--page")) page = v;
        else if (!strcmp(a, "--sessions")) P.sessions_path = v;
        else if (!strcmp(a, "--session")) session = minutes(v);
        else if (!strcmp(a, "--grace")) grace = minutes(v);
        else if (!strcmp(a, "--ipv6") && nipv6 < MAX_IPV6_FILES) P.ipv6_files[nipv6++] = v;
        else if (!strcmp(a, "--log")) log = v;
        else if (!strcmp(a, "-P")) pidfile = v;
        else { usage(); return 2; }
        i++;
    }
    if (!P.address || !inet_aton(P.address, &check) || (!P.terms && (!passes || !bindings))
        || session < 0 || (P.relay && (!P.stations || check.s_addr != htonl(GN_SERVER))) || (P.stations && (!P.sessions_path || !session || grace < 0))) {
        usage();
        return 2;
    }

    /* Tests run on spare ports and a stand-in hostapd. */
    P.nports = P.stations ? 1 : 2;
    P.ports[0] = P.stations ? STATION_PORT : REDIRECT_PORT;
    P.ports[1] = FORM_PORT;
    P.session_s = session * 60;
    P.grace_ms = grace * (int64_t)60000;
    env = getenv("RMC_PORTAL_PORTS");
    if (env) {
        char *end;

        P.ports[0] = (int)strtol(env, &end, 10);
        P.ports[1] = *end == ',' ? (int)strtol(end + 1, &end, 10) : 0;
        if (*end || P.ports[0] <= 0 || P.ports[1] <= 0) {
            usage();
            return 2;
        }
    }
    env = getenv("RMC_PORTAL_HOSTAPD");
    P.hostapd_dir = env && *env ? env : HOSTAPD_DIR;

    if (log && gp_log_open(log) != 0) {
        fprintf(stderr, "cannot open %s\n", log);
        return 1;
    }
    if (P.stations)
        keep_running();
    if (load_page(page) != 0) {
        gp_log("cannot read %s", page ? page : "the page");
        return 1;
    }
    for (i = 0; i < P.nports; i++)
        P.listen_fd[i] = -1;
    if (listen_all() != 0 && !P.stations)
        return 1;
    for (i = 0; i < MAX_CONN; i++)
        P.conns[i].fd = -1;
    gp_random(P.key, sizeof(P.key));
    if (daemon && gp_daemonize(pidfile) != 0) {
        gp_log("cannot detach or write %s", pidfile ? pidfile : "the pid file");
        return 1;
    }
    gp_signals();
    gp_init(&P.g, passes, bindings);
    gp_reload(&P.g, 1);
    if (P.stations)
        load_sessions();
    gp_log("started (%s, port %d)", P.terms ? "terms" : "guest passes", P.ports[P.nports - 1]);

    while (!gp_stop) {
        int64_t now = gp_mono_ms();
        int n = 0;

        if (now >= next_tick) {
            gp_reload(&P.g, gp_hup);
            gp_hup = 0;
            listen_all();
            if (P.relay)
                gr_networks();
            next_tick = now + 1000;
        }
        if (P.stations && now >= next_check) {
            check_sessions();
            next_check = now + SESSION_CHECK_MS;
        }
        for (i = 0; i < P.nports; i++) {
            pfd[n].fd = P.listen_fd[i];
            pfd[n].events = POLLIN;
            map[n++] = -1 - i;
        }
        for (i = 0; i < MAX_CONN; i++) {
            if (P.conns[i].fd < 0)
                continue;
            if (now >= P.conns[i].deadline_ms) {
                close_conn(&P.conns[i]);
                continue;
            }
            pfd[n].fd = P.conns[i].fd;
            pfd[n].events = P.conns[i].out ? POLLOUT : POLLIN;
            map[n++] = i;
        }
        if (P.relay)
            gr_poll(pfd + n);
        if (poll(pfd, (nfds_t)(P.relay ? n + GR_FDS : n), 250) <= 0)
            continue;
        if (P.relay)
            gr_pump();
        for (i = 0; i < n; i++) {
            if (!(pfd[i].revents & (POLLIN | POLLOUT | POLLHUP | POLLERR)))
                continue;
            if (map[i] < 0)
                accept_on(-1 - map[i]);
            else if (P.conns[map[i]].fd >= 0 && P.conns[map[i]].out)
                write_conn(&P.conns[map[i]]);
            else if (P.conns[map[i]].fd >= 0)
                read_conn(&P.conns[map[i]]);
        }
    }
    for (i = 0; i < MAX_CONN; i++)
        if (P.conns[i].fd >= 0)
            close(P.conns[i].fd);
    gp_log("stopped");
    return 0;
}
