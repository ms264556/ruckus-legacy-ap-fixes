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
    app->times_next_ms = 0;
    if (app->replay_quiet)
        return;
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

#define MSG_LEN(m) (3 + (size_t)lw_be16((m) + 1))

struct replay_file {
    uint8_t *buf;
    size_t len, closing;            /* closing: where the message begins that ends it with the radios on, len without one */
    int has_id;
    uint8_t id[32];
};

/* 0 for a whole file: one that ends early would leave the radios off */
static int load(struct lwac_app *app, const char *path, struct replay_file *f)
{
    struct stat st;
    FILE *fp;
    size_t at, last = 0;
    uint32_t off = 0, was = 0;
    memset(f, 0, sizeof(*f));
    if (!path || !(fp = fopen(path, "rb")))
        return -1;
    if (fstat(fileno(fp), &st) != 0 || st.st_size < 3 || st.st_size > REPLAY_MAX ||
        !(f->buf = malloc((size_t)st.st_size)) || fread(f->buf, 1, (size_t)st.st_size, fp) != (size_t)st.st_size) {
        fclose(fp);
        goto bad;
    }
    fclose(fp);
    f->len = (size_t)st.st_size;
    if (f->buf[0] == LWAC_FILE_FOR) {
        if (f->len < 39 || lw_be16(f->buf + 1) != 36 || lw_be32(f->buf + 35) != f->len - 39)
            goto bad;
        f->has_id = 1;
        memcpy(f->id, f->buf + 3, 32);
        f->len -= 39;
        memmove(f->buf, f->buf + 39, f->len);
    }
    for (at = 0; at < f->len; at += MSG_LEN(f->buf + at)) {
        uint8_t *m = f->buf + at;
        if (at + 3 > f->len || (m[0] != LWAPP_MSG_CFG_UPD_REQ && m[0] != LWAPP_MSG_WLAN_REQ) || at + MSG_LEN(m) > f->len)
            goto bad;
        if (m[0] == LWAPP_MSG_CFG_UPD_REQ) {
            lwac_patch_sysinfo_keep_ac(m + 3, lw_be16(m + 1), app->cache.profile);
            lwac_sb_radio_states(m + 3, lw_be16(m + 1), &off);
            was |= off;
        }
        last = at;
    }
    if (off)
        goto bad;
    f->closing = was ? last : f->len;
    return 0;
bad:
    free(f->buf);
    memset(f, 0, sizeof(*f));
    lwac_log(1, "%s is not whole", path);
    return -1;
}

/* As load, for the settings the controller planned last */
static int load_planned(struct lwac_app *app, const char *path, struct replay_file *f)
{
    const struct lwac_plan *plan = &app->cache.plan;
    if (load(app, path, f) != 0)
        return -1;
    if (!f->has_id || (plan->known && memcmp(f->id, plan->id, 32) == 0))
        return 0;
    lwac_log(1, "%s is of before a change", path);
    free(f->buf);
    memset(f, 0, sizeof(*f));
    return -1;
}

/* The network a message is for: 1 for one that adds it, 2 for its keys, 0 for the AP's settings */
static int network_of(const uint8_t *m, uint8_t *radio, uint16_t *wid)
{
    const uint8_t *e = m + 3;
    size_t len = lw_be16(m + 1);
    if (m[0] == LWAPP_MSG_WLAN_REQ && len >= 8 && (e[0] == LWAPP_EL_ADD_WLAN || e[0] == LWAPP_EL_UPD_WLAN)) {
        *radio = e[3];
        *wid = lw_be16(e + (e[0] == LWAPP_EL_ADD_WLAN ? 6 : 4));
        return e[0] == LWAPP_EL_ADD_WLAN ? 1 : 2;
    }
    if (len >= 12 && e[0] == LWAPP_EL_VENDOR && lw_be16(e + 7) == 0x0017) { /* as lwac_cache_note_vlan_keys */
        *radio = e[9];
        *wid = lw_be16(e + 10);
        return 2;
    }
    return 0;
}

static int has_network(const struct lwac_sb *sb, uint8_t radio, int wid)
{
    int i;
    for (i = 0; i < LWAC_MAX_WLANS; i++)
        if (sb->applied_wlan_valid[i] && sb->applied_wlan_radio[i] == radio && (wid < 0 || sb->applied_wlan_id[i] == wid))
            return 1;
    return 0;
}

/* The radios that are to be on: those in keep, or all */
static void set_radios_on(uint8_t *el, size_t len, uint32_t keep)
{
    size_t p;
    for (p = 0; p + 3 <= len && p + MSG_LEN(el + p) <= len; p += MSG_LEN(el + p))
        if (el[p] == LWAPP_EL_ADMIN_STATE && lw_be16(el + p + 1) >= 2 && el[p + 3] < 32 && (keep & (1u << el[p + 3])))
            el[p + 4] = 1;
}

static size_t put_msg(uint8_t *o, uint8_t type, const uint8_t *p, size_t len)
{
    o[0] = type;
    lw_put_be16(o + 1, (uint16_t)len);
    memcpy(o + 3, p, len);
    return 3 + len;
}

/* The most a cached network takes, as messages of a file: itself, two keys, its keys per VLAN */
#define CACHED_MAX (3 + LWAC_MAX_WLAN_BLOB + 2 * (3 + LWAC_KEY_UPDATE) + 3 + LWAC_MAX_VLAN_KEYS)

static size_t put_cached(const struct lwac_app *app, const struct lwac_wlan_blob *w, uint8_t *o)
{
    const struct lwac_vlan_keys *v = app->cache.vkeys;
    uint8_t upd[LWAC_KEY_UPDATE];
    size_t n = put_msg(o, LWAPP_MSG_WLAN_REQ, w->data, w->len), len;
    int k;
    for (k = 0; k < 2; k++)
        if ((len = lwac_cached_key(app, w, k, upd)) != 0)
            n += put_msg(o + n, LWAPP_MSG_WLAN_REQ, upd, len);
    for (k = 0; k < LWAC_MAX_WLANS; k++)
        if (v[k].used && v[k].radio == w->radio && v[k].wlan_id == w->wlan_id)
            n += put_msg(o + n, v[k].msg_type, v[k].data, v[k].len);
    return n;
}

static enum lwac_plan_use cached_use(const struct lwac_app *app, uint8_t radio, uint16_t wid)
{
    const struct lwac_wlan_blob *w = app->cache.wlans;
    int i;
    for (i = 0; i < LWAC_MAX_WLANS; i++)
        if (w[i].used && w[i].radio == radio && w[i].wlan_id == wid)
            return lwac_cache_planned(&app->cache, radio, wid, w[i].data, w[i].len);
    return LWAC_NOT_PLANNED;
}

/* The settings in messages the AP gets before its driver listens */
static void without_radar(const struct lwac_app *app, uint8_t *out, size_t n)
{
    size_t at;
    if (lwac_radar_holds(app))
        for (at = 0; at < n; at += MSG_LEN(out + at))
            if (out[at] == LWAPP_MSG_CFG_UPD_REQ)
                lwac_radar_open(app, out + at + 3, lw_be16(out + at + 1));
}

/*
 * What is to be sent of the file: the networks the controller still plans. Those the file does not have as planned come from the
 * cache. When the controller stopped in the middle, only networks the AP does not have: a radio with networks on the air stays there,
 * and networks that are set keep their keys, which are newer.
 */
static int begin(struct lwac_app *app, int rest)
{
    const struct lwac_plan *plan = &app->cache.plan;
    struct lwac_sb *sb = &app->sb;
    struct replay_file f;
    struct { uint8_t radio; uint16_t wid; } taken[LWAC_MAX_WLANS];
    uint32_t working = 0;
    uint8_t *out;
    size_t at, n = 0, cached = 0;
    int i, k, adds = 0;
    /* Neither while the plan for a new configuration is on its way */
    load_planned(app, app->replay_path, &f);
    if (rest)
        for (i = 0; i < 32; i++)
            if (!(sb->radios_off & (1u << i)) && has_network(sb, (uint8_t)i, -1))
                working |= 1u << i;
    for (i = 0; i < LWAC_MAX_WLANS; i++)
        cached += app->cache.wlans[i].used;
    if (!(out = malloc(f.len + cached * CACHED_MAX + 3 + (sb->off_upd ? sb->off_upd_len : 0)))) {
        free(f.buf);
        return -1;
    }
    for (at = 0; at < f.len && at != f.closing; at += MSG_LEN(f.buf + at)) {
        const uint8_t *m = f.buf + at;
        uint8_t radio = 0;
        uint16_t wid = 0;
        int kind = network_of(m, &radio, &wid);
        if (kind == 1) {
            enum lwac_plan_use use = lwac_cache_planned(&app->cache, radio, wid, m + 3, lw_be16(m + 1));
            if ((rest && has_network(sb, radio, wid)) || lwac_times_off(app, radio, wid) || use == LWAC_NOT_PLANNED || adds == LWAC_MAX_WLANS ||
                (use == LWAC_PLANNED_OTHERWISE && cached_use(app, radio, wid) == LWAC_PLANNED))
                continue;
            taken[adds].radio = radio;
            taken[adds++].wid = wid;
        } else if (kind == 2) {
            for (i = 0; i < adds && (taken[i].radio != radio || taken[i].wid != wid); i++) ;
            if (i == adds)
                continue;
        }
        memcpy(out + n, m, MSG_LEN(m));
        if (m[0] == LWAPP_MSG_CFG_UPD_REQ && !kind)
            set_radios_on(out + n + 3, lw_be16(m + 1), working);
        n += MSG_LEN(m);
    }
    /* One after the other, as the controller sends them. An older controller's file is all of it */
    for (i = 0; i < LWAC_MAX_WLANS && (!f.buf || plan->known); i++) {
        const struct lwac_wlan_blob *w = &app->cache.wlans[i];
        if (!w->used || (rest && has_network(sb, w->radio, w->wlan_id)) || adds == LWAC_MAX_WLANS ||
            lwac_times_off(app, w->radio, w->wlan_id) || cached_use(app, w->radio, w->wlan_id) == LWAC_NOT_PLANNED)
            continue;
        for (k = 0; k < adds && (taken[k].radio != w->radio || taken[k].wid != w->wlan_id); k++) ;
        if (k < adds)
            continue;
        taken[adds].radio = w->radio;
        taken[adds++].wid = w->wlan_id;
        n += put_cached(app, w, out + n);
    }
    if (rest && !adds)
        n = 0;
    if (!adds && (rest ? !sb->radios_off || (!f.buf && !sb->off_upd) : !f.buf)) {
        free(out);
        free(f.buf);
        return -1;
    }
    if (rest && sb->off_upd) {
        out[n] = LWAPP_MSG_CFG_UPD_REQ;
        lw_put_be16(out + n + 1, (uint16_t)sb->off_upd_len);
        memcpy(out + n + 3, sb->off_upd, sb->off_upd_len);
        lwac_patch_sysinfo_keep_ac(out + n + 3, sb->off_upd_len, app->cache.profile);
        set_radios_on(out + n + 3, sb->off_upd_len, 0xffffffffu);
        n += 3 + sb->off_upd_len;
    } else if (f.buf && f.closing < f.len) {
        memcpy(out + n, f.buf + f.closing, f.len - f.closing);
        n += f.len - f.closing;
    }
    free(f.buf);
    free(app->replay);
    without_radar(app, out, n);
    for (at = 0; at < n; at += MSG_LEN(out + at))
        if (out[at] == LWAPP_MSG_CFG_UPD_REQ)
            lwac_channel_keep(app, out + at + 3, lw_be16(out + at + 1));
    app->replay = out;
    app->replay_len = n;
    app->replay_at = 0;
    app->replay_quiet = 0;
    next(app);
    return 0;
}

/* The AP's settings alone, from the last message of the file that has them: with the radios on */
int lwac_replay_settings(struct lwac_app *app)
{
    struct replay_file f;
    size_t at, last = 0, n;
    uint8_t *m;
    if (load_planned(app, app->replay_path, &f) != 0)
        return -1;
    for (at = 0; at < f.len; at += MSG_LEN(f.buf + at))
        if (f.buf[at] == LWAPP_MSG_CFG_UPD_REQ && network_of(f.buf + at, &(uint8_t){ 0 }, &(uint16_t){ 0 }) == 0)
            last = at + 1;
    if (!last || !(m = malloc(MSG_LEN(f.buf + last - 1)))) {
        free(f.buf);
        return -1;
    }
    n = MSG_LEN(f.buf + last - 1);
    memcpy(m, f.buf + last - 1, n);
    free(f.buf);
    without_radar(app, m, n);
    lwac_channel_keep(app, m + 3, n - 3);
    free(app->replay);
    app->replay = m;
    app->replay_len = n;
    app->replay_at = 0;
    app->replay_quiet = 1;
    next(app);
    return 0;
}

int lwac_replay_has_network(const struct lwac_sb *sb, uint8_t radio, uint16_t wid)
{
    return has_network(sb, radio, wid);
}

/* A Configure Update written as its differences from the base; its length, or 0 when they do not fit */
static size_t like_base(const uint8_t *base, size_t base_len, const uint8_t *p, size_t len, uint8_t *out)
{
    size_t n = 0;
    while (len >= 6) {
        size_t off = lw_be16(p), same = lw_be16(p + 2), own = lw_be16(p + 4);
        if (off + same > base_len || 6 + own > len || n + same + own > 0xffff)
            return 0;
        memcpy(out + n, base + off, same);
        memcpy(out + n + same, p + 6, own);
        n += same + own;
        p += 6 + own;
        len -= 6 + own;
    }
    return len ? 0 : n;
}

/* The messages of the networks in on, from the file the controller left for that. Read one by one: with many networks it is large */
static int load_rest(struct lwac_app *app, struct lwac_wlan_auth *const *on, int ons, uint8_t *found, struct replay_file *f)
{
    const struct lwac_plan *plan = &app->cache.plan;
    struct stat st;
    uint8_t h[39], *more, *base = NULL, *piece = NULL;
    size_t at = 0, end, base_len = 0, len;
    uint32_t off = 0;
    int i, in = -1;
    FILE *fp;
    memset(f, 0, sizeof(*f));
    if (!app->rest_path || !(fp = fopen(app->rest_path, "rb")))
        return -1;
    if (fstat(fileno(fp), &st) != 0 || fread(h, 1, 3, fp) != 3)
        goto bad;
    end = (size_t)st.st_size;
    if (h[0] == LWAC_FILE_FOR) {
        if (lw_be16(h + 1) != 36 || fread(h + 3, 1, 36, fp) != 36 || lw_be32(h + 35) != end - 39)
            goto bad;
        if (!plan->known || memcmp(h + 3, plan->id, 32) != 0) {
            lwac_log(1, "%s is of before a change", app->rest_path);
            fclose(fp);
            return -1;
        }
        at = 39;
    }
    for (; at < end; at += MSG_LEN(h)) {
        if (fseek(fp, (long)at, SEEK_SET) != 0 || fread(h, 1, 3, fp) != 3 || at + MSG_LEN(h) > end ||
            (h[0] != LWAPP_MSG_CFG_UPD_REQ && h[0] != LWAPP_MSG_WLAN_REQ && h[0] != LWAC_FILE_NET && h[0] != LWAC_FILE_BASE && h[0] != LWAC_FILE_LIKE))
            goto bad;
        if (h[0] == LWAC_FILE_NET) {
            if (lw_be16(h + 1) != 3 || fread(h + 3, 1, 3, fp) != 3)
                goto bad;
            for (in = -1, i = 0; i < ons; i++)
                if (on[i]->radio == h[3] && on[i]->wlan_id == lw_be16(h + 4))
                    in = i;
            continue;
        }
        len = lw_be16(h + 1);
        if (h[0] == LWAC_FILE_BASE) {
            if (base || !(base = malloc(len + 1)) || fread(base, 1, len, fp) != len)
                goto bad;
            base_len = len;
            continue;
        }
        if (in < 0)
            continue;
        if (!(more = realloc(f->buf, f->len + 3 + (h[0] == LWAC_FILE_LIKE ? 0xffff : len))))
            goto bad;
        f->buf = more;
        more += f->len;
        if (h[0] == LWAC_FILE_LIKE) {
            if (!base || !(piece = malloc(len + 1)) || fread(piece, 1, len, fp) != len || !(len = like_base(base, base_len, piece, len, more + 3)))
                goto bad;
            free(piece);
            piece = NULL;
        } else if (fread(more + 3, 1, len, fp) != len) {
            goto bad;
        }
        more[0] = h[0] == LWAC_FILE_LIKE ? LWAPP_MSG_CFG_UPD_REQ : h[0];
        lw_put_be16(more + 1, (uint16_t)len);
        if (more[0] == LWAPP_MSG_CFG_UPD_REQ) {
            lwac_patch_sysinfo_keep_ac(more + 3, len, app->cache.profile);
            lwac_sb_radio_states(more + 3, len, &off);
        }
        f->len += 3 + len;
        found[in] = 1;
    }
    if (off)
        goto bad;
    fclose(fp);
    free(base);
    return 0;
bad:
    fclose(fp);
    free(base);
    free(piece);
    free(f->buf);
    memset(f, 0, sizeof(*f));
    memset(found, 0, (size_t)ons);
    lwac_log(1, "%s is not whole", app->rest_path);
    return -1;
}

/*
 * As the controller does it: off with a Delete WLAN, on with the messages it left for that (LWAC_FILE_NET, then those of one network).
 * Without them a network this program took off comes from the cache.
 */
void lwac_replay_networks(struct lwac_app *app, const struct lwac_wlan_auth *const *off, int offs, struct lwac_wlan_auth *const *on, int ons)
{
    static const uint8_t companion[11] = { LWAPP_EL_VENDOR, 0, 8, 0x00, 0x16, 0x81, 0x68, 0x00, 0x03, 0x01, 0x00 };
    struct replay_file f;
    uint8_t *out, del[6 + sizeof(companion)] = { LWAPP_EL_DEL_WLAN, 0, 3 }, found[LWAC_MAX_WLANS] = { 0 };
    size_t n = 0;
    int i, k, adds = 0;
    memset(&f, 0, sizeof(f));
    if (ons)
        load_rest(app, on, ons, found, &f);
    for (i = 0; i < ons; i++)
        adds += !found[i] && cached_use(app, on[i]->radio, on[i]->wlan_id) != LWAC_NOT_PLANNED;
    if (!(out = malloc((size_t)offs * (3 + sizeof(del)) + f.len + (size_t)adds * CACHED_MAX + 1))) {
        free(f.buf);
        return;
    }
    memcpy(del + 6, companion, sizeof(companion));
    for (i = 0; i < offs; i++) {
        del[3] = off[i]->radio;
        lw_put_be16(del + 4, off[i]->wlan_id);
        n += put_msg(out + n, LWAPP_MSG_WLAN_REQ, del, sizeof(del));
    }
    if (f.len)
        memcpy(out + n, f.buf, f.len);
    n += f.len;
    free(f.buf);
    for (i = 0; i < ons; i++) {
        const struct lwac_wlan_blob *w = app->cache.wlans;
        if (found[i]) {
            adds++;
            continue;
        }
        for (k = 0; k < LWAC_MAX_WLANS; k++)
            if (w[k].used && w[k].radio == on[i]->radio && w[k].wlan_id == on[i]->wlan_id)
                break;
        if (k < LWAC_MAX_WLANS && cached_use(app, on[i]->radio, on[i]->wlan_id) != LWAC_NOT_PLANNED)
            n += put_cached(app, &w[k], out + n);
        else if (on[i]->opens == 1)
            lwac_log(1, "nothing to put network %u of radio %u on the air with: tried again", on[i]->wlan_id, on[i]->radio);
    }
    if (!n) {
        free(out);
        return;
    }
    without_radar(app, out, n);
    app->replay = out;
    app->replay_len = n;
    app->replay_at = 0;
    app->replay_quiet = !adds;
    next(app);
}

/* 0 when the first message is on its way */
int lwac_replay_start(struct lwac_app *app)
{
    return begin(app, 0);
}

/* The controller is lost: what it had not set yet of the AP's join comes from the file */
void lwac_replay_finish(struct lwac_app *app)
{
    int i, set = 0;
    for (i = 0; i < 32; i++)
        set |= has_network(&app->sb, (uint8_t)i, -1);
    /* An older controller does not say what it has deleted since: its file is not for an AP that is on the air */
    if (!app->cache.plan.known && !app->sb.radios_off && set)
        return;
    if (app->sb.state == LWAC_ST_RUN && app->sb.keyed && !app->replay && begin(app, 1) == 0)
        lwac_log(1, "the controller stopped before the AP had its networks: the rest is set without it");
}

/* The AP joins again, or the controller is back and sets it up */
void lwac_replay_stop(struct lwac_app *app)
{
    free(app->replay);
    app->replay = NULL;
    app->script_runs = 0;
}

/* The AP's answer to a message of the file; 1 when it was one, which the controller has not asked for */
int lwac_replay_answer(struct lwac_app *app, uint8_t msg_type, uint8_t seq, const uint8_t *payload, size_t plen)
{
    const uint8_t *m;
    uint16_t len;
    if (!app->replay || seq != app->replay_seq)
        return 0;
    m = app->replay + app->replay_at;
    if (msg_type != m[0] + 1)
        return 0;
    len = lw_be16(m + 1);
    if (m[0] == LWAPP_MSG_WLAN_REQ && len >= 6 && m[3] == LWAPP_EL_DEL_WLAN) { /* also when it says that it has none */
        lwac_sb_forget_applied_wlan(&app->sb, m[6], lw_be16(m + 7));
    } else if (lwac_result_of(payload, plen)) {
        lwac_log(1, "the AP refused message 0x%02x of the offline configuration (element %u, radio %u)", m[0], len ? m[3] : 0, len > 3 ? m[6] : 0);
    } else if (m[0] == LWAPP_MSG_WLAN_REQ && len >= 8) {
        uint8_t radio = m[6];
        if (m[3] == LWAPP_EL_ADD_WLAN) {
            uint8_t h[32], plain[32];
            lwac_hash_wlan(m + 3, len, h, plain);
            lwac_sb_commit_applied_wlan(&app->sb, radio, lw_be16(m + 9), h, plain);
            lwac_forget_wlan_keys(app, radio, lw_be16(m + 9));
            lwac_sync_wlan_keys(app, radio, lw_be16(m + 9), m + 3, len);
            lwac_cache_update_wlan_key(&app->cache, radio, lw_be16(m + 9), m + 3, len, NULL);
        } else if (m[3] == LWAPP_EL_UPD_WLAN) {
            lwac_sync_wlan_keys(app, radio, lw_be16(m + 7), m + 3, len);
            lwac_cache_update_wlan_key(&app->cache, radio, lw_be16(m + 7), m + 3, len, NULL);
        }
    }
    if (!lwac_result_of(payload, plen))
        lwac_cache_note_vlan_keys(&app->cache, m[0], m + 3, len);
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
