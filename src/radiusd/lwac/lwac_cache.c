// SPDX-License-Identifier: MIT
/*
 * lwac_cache.c - Atomic binary cache for 0x0b Configure Response and 0x25 WLAN Configure Request blobs,
 * plus parser for lwac-auth.conf (local WPA2/WPA3/DPSK authenticator config) and SysInfo 0x550/0x551 patching.
 */
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>

#include "lwac.h"

#define CACHE_MAGIC   0x4c574143u /* "LWAC" */
#define CACHE_VERSION 1u

struct cache_hdr {
    uint32_t magic;
    uint32_t version;
    uint32_t crc32;
    uint32_t cfg_resp_len;
    uint8_t ap_mac[6];
    uint8_t ap_ver[8];
    uint8_t profile;
    uint8_t wlan_count;
};

/* ---- Profile & SysInfo keep-AC patching ---- */

enum lwac_profile lwac_profile_from_str(const char *s)
{
    if (!s) return LWAC_PROF_ZD1051;
    if (strcmp(s, "ul2007") == 0)  return LWAC_PROF_UL2007;
    if (strcmp(s, "ul20015") == 0) return LWAC_PROF_UL20015;
    if (strcmp(s, "ul20019") == 0) return LWAC_PROF_UL20019;
    if (strcmp(s, "zd1012") == 0) return LWAC_PROF_ZD1012;
    if (strcmp(s, "zd1031") == 0) return LWAC_PROF_ZD1031;
    if (strcmp(s, "zd9123") == 0) return LWAC_PROF_ZD9123;
    if (strcmp(s, "zd983") == 0) return LWAC_PROF_ZD983;
    if (strcmp(s, "zd983early") == 0) return LWAC_PROF_ZD983_EARLY;
    return LWAC_PROF_ZD1051;
}

enum lwac_profile lwac_profile_from_ver(const uint8_t ver[8])
{
    if (ver[0] == 200 && ver[1] == 7)  return LWAC_PROF_UL2007;
    if (ver[0] == 200 && ver[1] == 15) return LWAC_PROF_UL20015;
    if (ver[0] == 200 && ver[1] == 19) return LWAC_PROF_UL20019;
    if (ver[0] == 10 && ver[1] == 1)   return LWAC_PROF_ZD1012;
    if (ver[0] == 10 && ver[1] == 3)   return LWAC_PROF_ZD1031;
    if (ver[0] == 9 && ver[1] == 12)   return LWAC_PROF_ZD9123;
    if (ver[0] == 9 && ver[1] == 8)    return LWAC_PROF_ZD983;
    return LWAC_PROF_ZD1051;
}

const char *lwac_profile_name(enum lwac_profile p)
{
    switch (p) {
    case LWAC_PROF_UL2007:      return "ul2007";
    case LWAC_PROF_UL20015:     return "ul20015";
    case LWAC_PROF_UL20019:     return "ul20019";
    case LWAC_PROF_ZD1012:      return "zd1012";
    case LWAC_PROF_ZD1031:      return "zd1031";
    case LWAC_PROF_ZD9123:      return "zd9123";
    case LWAC_PROF_ZD983:       return "zd983";
    case LWAC_PROF_ZD983_EARLY: return "zd983early";
    default:                    return "zd1051";
    }
}

/*
 * SysInfo offsets of allow_all_ac (0x550 in 10.5.1) and keep_ac (0x551 in 10.5.1):
 *   - 10.5.1 / 200.15: 0x550, 0x551 (gaps in 200.15 start at 0x571)
 *   - 200.19: +133 bytes (Add 0x0c, 4; Add 0x1a4, 129) -> 0x5d5, 0x5d6
 *   - 10.3.1: -64 bytes (Cut 0x164, 64) -> 0x510, 0x511
 *   - 10.1.2: -65 bytes (Cut 0x29, 2; Cut 0x164, 64; Add 0x319, 1) -> 0x50f, 0x510
 *   - 200.7: -66 bytes (Cut 0x29, 2; Cut 0x164, 64) -> 0x50e, 0x50f
 */
int lwac_sysinfo_keep_ac_offset(enum lwac_profile p, int *off_550, int *off_551)
{
    switch (p) {
    case LWAC_PROF_ZD1051:
    case LWAC_PROF_UL20015:
        *off_550 = 0x550; *off_551 = 0x551; return 0;
    case LWAC_PROF_UL20019:
        *off_550 = 0x5d5; *off_551 = 0x5d6; return 0;
    case LWAC_PROF_ZD1031:
        *off_550 = 0x510; *off_551 = 0x511; return 0;
    case LWAC_PROF_ZD1012:
        *off_550 = 0x50f; *off_551 = 0x510; return 0;
    case LWAC_PROF_UL2007:
        *off_550 = 0x50e; *off_551 = 0x50f; return 0;
    case LWAC_PROF_ZD9123:
        *off_550 = 0x4e3; *off_551 = 0x4e4; return 0;
    case LWAC_PROF_ZD983:
    case LWAC_PROF_ZD983_EARLY:
        *off_550 = 0x4c6; *off_551 = 0x4c7; return 0;
    default:
        return -1;
    }
}

int lwac_sysinfo_tun_enc_offset(enum lwac_profile p)
{
    switch (p) {
    case LWAC_PROF_ZD1051:
    case LWAC_PROF_UL20015:
    case LWAC_PROF_ZD1031:
        return 0x6f;
    case LWAC_PROF_ZD1012:
    case LWAC_PROF_UL2007:
        return 0x6d;
    case LWAC_PROF_UL20019:
        return 0x73;
    case LWAC_PROF_ZD9123:
    case LWAC_PROF_ZD983:
    case LWAC_PROF_ZD983_EARLY:
        return 0x41;
    default:
        return -1;
    }
}

/*
 * Patch Vendor Specific (104) sub-element 0x000a (SysInfo) inside a reassembled 0x0b/0x0c payload
 * so allow_all_ac=0 and keep_ac=1 — preventing apmgr from wiping primary/secondary controller IPs.
 */
int lwac_patch_sysinfo_keep_ac(uint8_t *elems, size_t len, enum lwac_profile p)
{
    int off0, off1, patched = 0;
    size_t pos = 0;
    if (lwac_sysinfo_keep_ac_offset(p, &off0, &off1) != 0)
        return 0;
    while (pos + 3 <= len) {
        uint8_t etype = elems[pos];
        uint16_t elen = lw_be16(elems + pos + 1);
        if (pos + 3 + elen > len)
            break;
        if (etype == LWAPP_EL_VENDOR && elen >= 8) {
            uint8_t *v = elems + pos + 3;
            /* Vendor ID 00 16 81 68 followed by sub-elements [u16 id][u16 len][...] */
            if (v[0] == 0x00 && v[1] == 0x16 && v[2] == 0x81 && v[3] == 0x68) {
                size_t sp = 4;
                while (sp + 4 <= elen) {
                    uint16_t sid = lw_be16(v + sp);
                    uint16_t slen = lw_be16(v + sp + 2);
                    if (sp + 4 + slen > elen)
                        break;
                    /* SysInfo sub-element 0x000a: offsets in ZdWireProfile are measured from sub-element header (sp).
                     * Bound against elen because ZD 10.1.2 writes 3240 into the u16 length field while SysInfo is 3151 B. */
                    if (sid == 0x000a && sp + (size_t)off1 < elen) {
                        v[sp + off0] = 0;
                        v[sp + off1] = 1;
                        patched = 1;
                        break;
                    }
                    sp += 4 + slen;
                }
            }
        }
        pos += 3 + elen;
    }
    return patched;
}

int lwac_extract_clear_sysinfo_tun_enc(uint8_t *elems, size_t len, enum lwac_profile p, uint8_t *tun_enc_out)
{
    int off = lwac_sysinfo_tun_enc_offset(p);
    size_t pos = 0;
    if (off < 0)
        return 0;
    while (pos + 3 <= len) {
        uint8_t etype = elems[pos];
        uint16_t elen = lw_be16(elems + pos + 1);
        if (pos + 3 + elen > len)
            break;
        if (etype == LWAPP_EL_VENDOR && elen >= 8) {
            uint8_t *v = elems + pos + 3;
            if (v[0] == 0x00 && v[1] == 0x16 && v[2] == 0x81 && v[3] == 0x68) {
                size_t sp = 4;
                while (sp + 4 <= elen) {
                    uint16_t sid = lw_be16(v + sp);
                    uint16_t slen = lw_be16(v + sp + 2);
                    if (sp + 4 + slen > elen)
                        break;
                    if (sid == 0x000a && sp + (size_t)off < elen) {
                        if (tun_enc_out)
                            *tun_enc_out = v[sp + off] != 0 ? 1 : 0;
                        v[sp + off] = 0;
                        return 1;
                    }
                    sp += 4 + slen;
                }
            }
        }
        pos += 3 + elen;
    }
    return 0;
}

/* SysInfo.Time, seconds since 1970: the AP sets its clock by it. NULL when there is none */
static uint8_t *sysinfo_time(uint8_t *elems, size_t len, enum lwac_profile p)
{
    static const uint8_t vendor[4] = { 0x00, 0x16, 0x81, 0x68 };
    size_t time_at = p == LWAC_PROF_UL20019 ? 0x10 : 0x0c, pos, sp;
    for (pos = 0; pos + 3 <= len && pos + 3 + lw_be16(elems + pos + 1) <= len; pos += 3 + (size_t)lw_be16(elems + pos + 1)) {
        uint8_t *v = elems + pos + 3;
        size_t elen = lw_be16(elems + pos + 1);
        if (elems[pos] != LWAPP_EL_VENDOR || elen < 8 || memcmp(v, vendor, 4) != 0)
            continue;
        for (sp = 4; sp + 4 <= elen; sp += 4 + (size_t)lw_be16(v + sp + 2))
            if (lw_be16(v + sp) == 0x000a && sp + time_at + 4 <= elen)
                return v + sp + time_at;
    }
    return NULL;
}

/* Of the AP's clock and the time the controller sent once the later: the clock may not be set yet */
void lwac_set_sysinfo_time(uint8_t *elems, size_t len, enum lwac_profile p, uint32_t now)
{
    uint8_t *t = sysinfo_time(elems, len, p);
    if (t && now > lw_be32(t))
        lw_put_be32(t, now);
}

void lwac_hash_cfg_resp(const uint8_t *elems, size_t len, enum lwac_profile p, uint8_t out_hash[32])
{
    uint8_t *tmp = malloc(len ? len : 1), *t;
    if (!tmp) {
        lwac_sha256(elems, len, out_hash);
        return;
    }
    if (len)
        memcpy(tmp, elems, len);
    if ((t = sysinfo_time(tmp, len, p)) != NULL)
        memset(t, 0, 4); /* another at every join */
    lwac_channel_forget(tmp, len, p);
    lwac_sha256(tmp, len, out_hash);
    free(tmp);
}

/* Of the settings in full, those in which two configurations may differ */
static uint8_t *comparable(const uint8_t *p, size_t len, enum lwac_profile prof)
{
    uint8_t *c = malloc(len ? len : 1), *t;
    if (!c)
        return NULL;
    memcpy(c, p, len);
    if ((t = sysinfo_time(c, len, prof)) != NULL)
        memset(t, 0, 4);
    return c;
}

/* One bit per element of the settings a running AP takes; 0 for any other */
uint8_t lwac_live_bit(uint8_t element)
{
    return element == 5 ? 1 : element == 8 ? 2 : element == 12 ? 4 : 0;
}

/*
 * Whether a running AP takes all that is another in a Configure Update: its name (5) and its radios (8, 12). The controller sends
 * just these to a running AP too; the rest comes with a join. which: the elements that are another.
 */
int lwac_cfg_only_live(const uint8_t *was, size_t was_len, const uint8_t *is, size_t is_len, enum lwac_profile p, uint8_t *which)
{
    uint8_t *a = comparable(was, was_len, p), *b = comparable(is, is_len, p);
    size_t i = 0, j = 0;
    int same = a && b;
    *which = 0;
    while (same && i + 3 <= was_len && j + 3 <= is_len) {
        size_t n = 3 + (size_t)lw_be16(a + i + 1), m = 3 + (size_t)lw_be16(b + j + 1);
        same = a[i] == b[j] && i + n <= was_len && j + m <= is_len;
        if (same && (n != m || memcmp(a + i, b + j, n) != 0)) {
            *which |= lwac_live_bit(a[i]);
            same = lwac_live_bit(a[i]) != 0;
        }
        i += n;
        j += m;
    }
    same = same && i == was_len && j == is_len;
    free(a);
    free(b);
    return same;
}

/* ---- Cache binary persistence ---- */

static void extract_wb_keys(const uint8_t *payload, size_t len, struct lwac_wlan_blob *wb);

/* 1 when the message is a network's keys per VLAN (vendor id, 0x0017, radio, wlan id, ...) that were not stored yet */
int lwac_cache_note_vlan_keys(struct lwac_cache *c, uint8_t msg_type, const uint8_t *payload, size_t len)
{
    struct lwac_vlan_keys *k = NULL;
    int i;
    if (len < 3 + 9 || len > LWAC_MAX_VLAN_KEYS || payload[0] != LWAPP_EL_VENDOR ||
        lw_be16(payload + 1) < 9 || lw_be16(payload + 3 + 4) != 0x0017)
        return 0;
    for (i = 0; i < LWAC_MAX_WLANS && !k; i++)
        if (c->vkeys[i].used && c->vkeys[i].radio == payload[9] && c->vkeys[i].wlan_id == lw_be16(payload + 10))
            k = &c->vkeys[i];
    for (i = 0; i < LWAC_MAX_WLANS && !k; i++)
        if (!c->vkeys[i].used)
            k = &c->vkeys[i];
    if (!k || (k->used && k->msg_type == msg_type && k->len == len && memcmp(k->data, payload, len) == 0))
        return 0;
    k->used = 1;
    k->radio = payload[9];
    k->wlan_id = lw_be16(payload + 10);
    k->msg_type = msg_type;
    k->len = (uint16_t)len;
    memcpy(k->data, payload, len);
    return 1;
}

/* 1 when it is another plan than before. Elements LWAC_EL_PLAN and LWAC_EL_PLANNED */
int lwac_cache_note_plan(struct lwac_cache *c, const uint8_t *p, size_t len)
{
    struct lwac_plan n;
    size_t at;
    int more = 0;
    memset(&n, 0, sizeof(n));
    for (at = 0; at + 3 <= len && at + 3 + lw_be16(p + at + 1) <= len; at += 3 + (size_t)lw_be16(p + at + 1)) {
        const uint8_t *v = p + at + 3;
        size_t l = lw_be16(p + at + 1);
        if (p[at] == LWAC_EL_PLAN && l == 32) {
            memcpy(n.id, v, 32);
            n.known = 1;
        } else if (p[at] == LWAC_EL_PLANNED && (n.count == LWAC_MAX_WLANS || l != 36)) {
            more = 1;
        } else if (p[at] == LWAC_EL_PLANNED) {
            n.net[n.count].radio = v[0];
            n.net[n.count].wlan_id = lw_be16(v + 1);
            n.net[n.count].flags = v[35];
            memcpy(n.net[n.count++].plain, v + 3, 32);
        }
    }
    /* Half a plan would take the networks that are not in it off the air */
    if (more)
        memset(&n, 0, sizeof(n));
    if ((!n.known && !more) || memcmp(&n, &c->plan, sizeof(n)) == 0)
        return 0;
    memcpy(&c->plan, &n, sizeof(n));
    return 1;
}

/*
 * Whether an AP without the controller may have a network as payload adds it. Without a plan every one. One that has changed since
 * is better than none, but not an open one that is not open any more.
 */
enum lwac_plan_use lwac_cache_planned(const struct lwac_cache *c, uint8_t radio, uint16_t wid, const uint8_t *payload, size_t len)
{
    uint8_t h[32], plain[32];
    int i;
    if (!c->plan.known)
        return LWAC_PLANNED;
    for (i = 0; i < c->plan.count && (c->plan.net[i].radio != radio || c->plan.net[i].wlan_id != wid); i++) ;
    if (i == c->plan.count || (c->plan.net[i].flags & LWAC_NET_TUNNEL))
        return LWAC_NOT_PLANNED;
    lwac_hash_wlan(payload, len, h, plain);
    if (memcmp(c->plan.net[i].plain, plain, 32) == 0)
        return LWAC_PLANNED;
    /* Bit 0x10 of its capabilities: with a key */
    return len >= 6 && !(payload[5] & 0x10) && !(c->plan.net[i].flags & LWAC_NET_OPEN) ? LWAC_NOT_PLANNED : LWAC_PLANNED_OTHERWISE;
}

static size_t put_plan(const struct lwac_plan *n, uint8_t *o)
{
    size_t at = 35;
    int i;
    o[0] = LWAC_EL_PLAN; lw_put_be16(o + 1, 32); memcpy(o + 3, n->id, 32);
    for (i = 0; i < n->count; i++, at += 39) {
        o[at] = LWAC_EL_PLANNED; lw_put_be16(o + at + 1, 36);
        o[at + 3] = n->net[i].radio; lw_put_be16(o + at + 4, n->net[i].wlan_id);
        memcpy(o + at + 6, n->net[i].plain, 32);
        o[at + 38] = n->net[i].flags;
    }
    return at;
}

int lwac_cache_load(struct lwac_cache *c, const char *path)
{
    FILE *fp;
    struct cache_hdr h;
    uint8_t *body = NULL;
    size_t body_len, off = 0;
    uint8_t i;

    memset(c, 0, sizeof(*c));
    if (!path || !*path)
        return -1;
    fp = fopen(path, "rb");
    if (!fp)
        return -1;
    if (fread(&h, sizeof(h), 1, fp) != 1 ||
        h.magic != CACHE_MAGIC || h.version != CACHE_VERSION ||
        h.cfg_resp_len > LWAC_MAX_CFG_RESP || h.wlan_count > LWAC_MAX_WLANS) {
        fclose(fp);
        return -1;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    long fsz = ftell(fp);
    if (fsz < (long)sizeof(h)) {
        fclose(fp);
        return -1;
    }
    body_len = (size_t)fsz - sizeof(h);
    if (fseek(fp, (long)sizeof(h), SEEK_SET) != 0) {
        fclose(fp);
        return -1;
    }
    body = malloc(body_len ? body_len : 1);
    if (!body) {
        fclose(fp);
        return -1;
    }
    if (body_len && fread(body, 1, body_len, fp) != body_len) {
        free(body);
        fclose(fp);
        return -1;
    }
    fclose(fp);
    if (lwac_crc32(body, body_len) != h.crc32) {
        lwac_log(1, "cache %s CRC mismatch; ignoring", path);
        free(body);
        return -1;
    }
    if (h.cfg_resp_len > body_len) {
        free(body);
        return -1;
    }
    memcpy(c->ap_mac, h.ap_mac, 6);
    memcpy(c->ap_ver, h.ap_ver, 8);
    c->profile = (enum lwac_profile)h.profile;
    c->cfg_resp_len = h.cfg_resp_len;
    memcpy(c->cfg_resp, body, h.cfg_resp_len);
    lwac_hash_cfg_resp(c->cfg_resp, c->cfg_resp_len, c->profile, c->cfg_resp_hash);
    off = h.cfg_resp_len;
    for (i = 0; i < h.wlan_count; i++) {
        uint8_t radio;
        uint16_t wid, dlen;
        if (off + 5 > body_len) {
            free(body);
            memset(c, 0, sizeof(*c));
            return -1;
        }
        radio = body[off];
        wid = lw_be16(body + off + 1);
        dlen = lw_be16(body + off + 3);
        off += 5;
        if (dlen > LWAC_MAX_WLAN_BLOB || off + dlen > body_len) {
            free(body);
            memset(c, 0, sizeof(*c));
            return -1;
        }
        c->wlans[i].used = 1;
        c->wlans[i].radio = radio;
        c->wlans[i].wlan_id = wid;
        c->wlans[i].len = dlen;
        memcpy(c->wlans[i].data, body + off, dlen);
        lwac_sha256(c->wlans[i].data, dlen, c->wlans[i].hash);
        extract_wb_keys(c->wlans[i].data, dlen, &c->wlans[i]);
        off += dlen;
    }
    /* Keys per VLAN: message type (1) length (2) message; a file of before has none */
    while (off + 3 <= body_len) {
        uint16_t dlen = lw_be16(body + off + 1);
        if (body[off] == LWAC_MSG_STORED && off + 3 + dlen <= body_len) {
            lwac_cache_note_plan(c, body + off + 3, dlen);
            break;
        }
        if (dlen > LWAC_MAX_VLAN_KEYS || off + 3 + dlen > body_len)
            break;
        lwac_cache_note_vlan_keys(c, body[off], body + off + 3, dlen);
        off += 3 + (size_t)dlen;
    }
    free(body);
    c->valid = (c->cfg_resp_len > 0);
    lwac_log(2, "loaded cache %s: cfg=%uB wlans=%u profile=%s",
             path, (unsigned)c->cfg_resp_len, (unsigned)h.wlan_count, lwac_profile_name(c->profile));
    return c->valid ? 0 : -1;
}

int lwac_cache_save(const struct lwac_cache *c, const char *path)
{
    char tmp[256];
    struct cache_hdr h;
    uint8_t *body;
    size_t body_len = c->cfg_resp_len, off = 0;
    int i, fd;
    uint8_t wcnt = 0;
    if (!path || !*path)
        return -1;
    if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
        return -1;
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        if (c->wlans[i].used) {
            wcnt++;
            body_len += 5 + c->wlans[i].len;
        }
        if (c->vkeys[i].used)
            body_len += 3 + (size_t)c->vkeys[i].len;
    }
    if (c->plan.known)
        body_len += 3 + 35 + 39 * (size_t)c->plan.count;
    body = malloc(body_len ? body_len : 1);
    if (!body)
        return -1;
    memcpy(body, c->cfg_resp, c->cfg_resp_len);
    off = c->cfg_resp_len;
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        if (!c->wlans[i].used)
            continue;
        body[off] = c->wlans[i].radio;
        lw_put_be16(body + off + 1, c->wlans[i].wlan_id);
        lw_put_be16(body + off + 3, c->wlans[i].len);
        memcpy(body + off + 5, c->wlans[i].data, c->wlans[i].len);
        off += 5 + c->wlans[i].len;
    }
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        if (!c->vkeys[i].used)
            continue;
        body[off] = c->vkeys[i].msg_type;
        lw_put_be16(body + off + 1, c->vkeys[i].len);
        memcpy(body + off + 3, c->vkeys[i].data, c->vkeys[i].len);
        off += 3 + (size_t)c->vkeys[i].len;
    }
    /* Last: v0.1.19 stops reading here */
    if (c->plan.known) {
        body[off] = LWAC_MSG_STORED;
        lw_put_be16(body + off + 1, (uint16_t)put_plan(&c->plan, body + off + 3));
    }
    memset(&h, 0, sizeof(h));
    h.magic = CACHE_MAGIC;
    h.version = CACHE_VERSION;
    h.crc32 = lwac_crc32(body, body_len);
    h.cfg_resp_len = c->cfg_resp_len;
    memcpy(h.ap_mac, c->ap_mac, 6);
    memcpy(h.ap_ver, c->ap_ver, 8);
    h.profile = (uint8_t)c->profile;
    h.wlan_count = wcnt;

    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        free(body);
        return -1;
    }
    if (write(fd, &h, sizeof(h)) != (ssize_t)sizeof(h) ||
        (body_len && write(fd, body, body_len) != (ssize_t)body_len) ||
        fsync(fd) != 0) {
        close(fd);
        unlink(tmp);
        free(body);
        return -1;
    }
    close(fd);
    free(body);
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

/* 1 when it is another, 2 when only its time is, by more than a day: not a write to the flash at every join */
int lwac_cache_set_cfg_resp(struct lwac_cache *c, const uint8_t *payload, size_t len)
{
    uint8_t hash[32], *was, *is;
    if (len == 0 || len > LWAC_MAX_CFG_RESP)
        return -1;
    lwac_hash_cfg_resp(payload, len, c->profile, hash);
    if (c->cfg_resp_len == len && memcmp(c->cfg_resp_hash, hash, 32) == 0) {
        was = sysinfo_time(c->cfg_resp, len, c->profile);
        is = sysinfo_time((uint8_t *)payload, len, c->profile);
        if (!was || !is || llabs((long long)lw_be32(is) - (long long)lw_be32(was)) <= 86400)
            return 0;
        memcpy(was, is, 4);
        return 2;
    }
    memcpy(c->cfg_resp, payload, len);
    c->cfg_resp_len = (uint32_t)len;
    memcpy(c->cfg_resp_hash, hash, 32);
    c->valid = 1;
    return 1; /* changed */
}

/*
 * A port set since the Configure Response would be as before at the next start without the controller. 1 when it was another, -1 when
 * it does not fit. Its length changes with the mesh settings; the response has a short vendor element as well.
 */
int lwac_cache_note_settings(struct lwac_cache *c, const uint8_t *p, size_t len)
{
    uint8_t was[32], *r = c->cfg_resp;
    size_t at, to, own = 0, old = 0;
    for (at = 0; at + 3 <= len && at + 3 + lw_be16(p + at + 1) <= len; at += 3 + (size_t)lw_be16(p + at + 1)) {
        uint16_t l = lw_be16(p + at + 1);
        if (p[at] != LWAC_EL_SETTINGS)
            continue;
        for (to = 0; to + 3 <= c->cfg_resp_len && to + 3 + lw_be16(r + to + 1) <= c->cfg_resp_len; to += 3 + (size_t)lw_be16(r + to + 1))
            if (r[to] == LWAPP_EL_VENDOR && lw_be16(r + to + 1) > old) {
                own = to + 3;
                old = lw_be16(r + to + 1);
            }
        if (!own || c->cfg_resp_len - old + l > LWAC_MAX_CFG_RESP)
            return -1;
        memcpy(was, c->cfg_resp_hash, 32);
        memmove(r + own + l, r + own + old, c->cfg_resp_len - own - old);
        lw_put_be16(r + own - 2, l);
        memcpy(r + own, p + at + 3, l);
        c->cfg_resp_len = (uint32_t)(c->cfg_resp_len - old + l);
        lwac_patch_sysinfo_keep_ac(r, c->cfg_resp_len, c->profile);
        lwac_extract_clear_sysinfo_tun_enc(r, c->cfg_resp_len, c->profile, NULL);
        lwac_hash_cfg_resp(r, c->cfg_resp_len, c->profile, c->cfg_resp_hash);
        return memcmp(was, c->cfg_resp_hash, 32) != 0;
    }
    return 0;
}

void lwac_hash_wlan(const uint8_t *payload, size_t len, uint8_t hash[32], uint8_t plain[32])
{
    uint8_t *m = malloc(len ? len : 1);
    size_t p = 0;
    lwac_sha256(payload, len, hash);
    memset(plain, 0, 32);
    if (!m)
        return;
    memcpy(m, payload, len);
    while (p + 3 <= len) {
        uint16_t el = lw_be16(m + p + 1);
        uint8_t *v = m + p + 3;
        if (p + 3 + el > len)
            break;
        if (m[p] == LWAPP_EL_ADD_WLAN && el >= 42 && lw_be32(v + 5) == 4) {
            memset(v + 9, 0, 16);
            v[41] = 0;
        }
        if (m[p] == LWAPP_EL_ADD_WLAN && el >= 91 && lw_be32(v + 54) == 8) {
            memset(v + 58, 0, 16);
            v[90] = 0;
        }
        p += 3 + (size_t)el;
    }
    lwac_sha256(m, len, plain);
    free(m);
}

static void extract_wlan_keys(const uint8_t *payload, size_t len,
                              uint8_t *have_gtk, uint8_t *gtk_id, uint8_t gtk[16],
                              uint8_t *have_igtk, uint8_t *igtk_id, uint8_t igtk[16])
{
    size_t p = 0;
    *have_gtk = 0;
    *have_igtk = 0;
    while (p + 3 <= len) {
        uint8_t t = payload[p];
        uint16_t el = lw_be16(payload + p + 1);
        if (p + 3 + el > len)
            break;
        if (t == LWAPP_EL_ADD_WLAN && el >= 42) {
            const uint8_t *v = payload + p + 3;
            if (lw_be32(v + 5) == 4) { /* CCMP GTK */
                memcpy(gtk, v + 9, 16);
                *gtk_id = v[41];
                *have_gtk = 1;
            }
            if (el >= 91 && lw_be32(v + 54) == 8) { /* BIP IGTK */
                memcpy(igtk, v + 58, 16);
                *igtk_id = v[90];
                *have_igtk = 1;
            }
        } else if (t == LWAPP_EL_UPD_WLAN && el >= 40) {
            const uint8_t *v = payload + p + 3;
            uint32_t cipher = lw_be32(v + 3);
            if (cipher == 4) { /* CCMP GTK */
                memcpy(gtk, v + 7, 16);
                *gtk_id = v[39];
                *have_gtk = 1;
            } else if (cipher == 8) { /* BIP IGTK */
                memcpy(igtk, v + 7, 16);
                *igtk_id = v[39];
                *have_igtk = 1;
            }
        }
        p += 3 + el;
    }
}

static void extract_wb_keys(const uint8_t *payload, size_t len, struct lwac_wlan_blob *wb)
{
    uint8_t hg = 0, gid = 0, g[16], hi = 0, iid = 0, ig[16];
    extract_wlan_keys(payload, len, &hg, &gid, g, &hi, &iid, ig);
    if (hg) { wb->gtk_id = gid; memcpy(wb->gtk, g, 16); wb->have_gtk = 1; }
    if (hi) { wb->igtk_id = iid; memcpy(wb->igtk, ig, 16); wb->have_igtk = 1; }
}

static void forget_vlan_keys(struct lwac_cache *c, uint8_t radio, uint16_t wlan_id)
{
    int i;
    for (i = 0; i < LWAC_MAX_WLANS; i++)
        if (c->vkeys[i].used && c->vkeys[i].radio == radio && c->vkeys[i].wlan_id == wlan_id)
            memset(&c->vkeys[i], 0, sizeof(c->vkeys[i]));
}

int lwac_cache_upsert_wlan(struct lwac_cache *c, uint8_t radio, uint16_t wlan_id,
                           const uint8_t *payload, size_t len, int *out_changed, int *out_gtk_only)
{
    int i, slot = -1;
    uint8_t hash[32];
    if (out_changed) *out_changed = 1;
    if (out_gtk_only) *out_gtk_only = 0;
    if (len == 0 || len > LWAC_MAX_WLAN_BLOB)
        return -1;
    lwac_sha256(payload, len, hash);
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        if (c->wlans[i].used && c->wlans[i].radio == radio && c->wlans[i].wlan_id == wlan_id) {
            slot = i;
            break;
        }
        if (!c->wlans[i].used && slot < 0)
            slot = i;
    }
    if (slot < 0)
        return -1;
    if (c->wlans[slot].used) {
        if (c->wlans[slot].len == len && memcmp(c->wlans[slot].hash, hash, 32) == 0) {
            if (out_changed) *out_changed = 0;
            return 0;
        }
        /* Detect GTK-only change when payload length matches and only key bytes changed */
        if (c->wlans[slot].len == len && out_gtk_only) {
            size_t j, diff_cnt = 0, first_diff = 0, last_diff = 0;
            for (j = 0; j < len; j++) {
                if (c->wlans[slot].data[j] != payload[j]) {
                    if (!diff_cnt) first_diff = j;
                    last_diff = j;
                    diff_cnt++;
                }
            }
            if (diff_cnt > 0 && first_diff >= 3 && (last_diff - first_diff) <= 56)
                *out_gtk_only = 1;
        }
    }
    c->wlans[slot].used = 1;
    c->wlans[slot].radio = radio;
    c->wlans[slot].wlan_id = wlan_id;
    c->wlans[slot].len = (uint16_t)len;
    memcpy(c->wlans[slot].data, payload, len);
    memcpy(c->wlans[slot].hash, hash, 32);
    /* Not those of the network that was here before: it may have had management frame protection, or clients on VLANs of their own */
    c->wlans[slot].have_gtk = c->wlans[slot].have_igtk = 0;
    extract_wb_keys(payload, len, &c->wlans[slot]);
    forget_vlan_keys(c, radio, wlan_id);
    return 0;
}

int lwac_cache_update_wlan_key(struct lwac_cache *c, uint8_t radio, uint16_t wlan_id,
                               const uint8_t *payload, size_t len, int *out_changed)
{
    int i;
    uint8_t hg = 0, gid = 0, g[16], hi = 0, iid = 0, ig[16];
    if (out_changed) *out_changed = 0;
    extract_wlan_keys(payload, len, &hg, &gid, g, &hi, &iid, ig);
    if (!hg && !hi)
        return 0;
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        struct lwac_wlan_blob *wb = &c->wlans[i];
        if (!wb->used || wb->radio != radio || wb->wlan_id != wlan_id)
            continue;
        if (hg && (!wb->have_gtk || wb->gtk_id != gid || memcmp(wb->gtk, g, 16) != 0)) {
            wb->have_gtk = 1; wb->gtk_id = gid; memcpy(wb->gtk, g, 16);
            if (out_changed) *out_changed = 1;
        }
        if (hi && (!wb->have_igtk || wb->igtk_id != iid || memcmp(wb->igtk, ig, 16) != 0)) {
            wb->have_igtk = 1; wb->igtk_id = iid; memcpy(wb->igtk, ig, 16);
            if (out_changed) *out_changed = 1;
        }
        return 0;
    }
    return -1;
}

void lwac_sync_wlan_keys(struct lwac_app *app, uint8_t radio, uint16_t wlan_id,
                         const uint8_t *payload, size_t len)
{
    uint8_t hg = 0, gid = 0, g[16], hi = 0, iid = 0, ig[16];
    struct lwac_wlan_auth *w = lwac_auth_find_id(&app->auth, radio, wlan_id);
    if (!w)
        return;
    extract_wlan_keys(payload, len, &hg, &gid, g, &hi, &iid, ig);
    if (hg) {
        w->has_gtk = 1;
        w->gtk_id = gid;
        memcpy(w->gtk, g, 16);
    }
    if (hi) {
        w->has_igtk = 1;
        w->igtk_id = iid;
        memcpy(w->igtk, ig, 16);
    }
}

/* The network with this id is another one now: nothing of the keys that the one before it had */
void lwac_forget_wlan_keys(struct lwac_app *app, uint8_t radio, uint16_t wlan_id)
{
    int i;
    struct lwac_wlan_auth *w = lwac_auth_find_id(&app->auth, radio, wlan_id);
    if (w)
        w->has_gtk = w->has_igtk = 0;
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        struct lwac_wlan_blob *wb = &app->cache.wlans[i];
        if (wb->used && wb->radio == radio && wb->wlan_id == wlan_id)
            wb->have_gtk = wb->have_igtk = 0;
    }
    forget_vlan_keys(&app->cache, radio, wlan_id);
}

int lwac_cache_remove_wlan(struct lwac_cache *c, uint8_t radio, uint16_t wlan_id)
{
    int i;
    forget_vlan_keys(c, radio, wlan_id);
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        if (c->wlans[i].used && c->wlans[i].radio == radio && c->wlans[i].wlan_id == wlan_id) {
            memset(&c->wlans[i], 0, sizeof(c->wlans[i]));
            return 1;
        }
    }
    return 0;
}

/* ---- lwac-auth.conf parser ---- */

static int hex_val(char ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

static int parse_hex(const char *s, uint8_t *out, size_t max_len, size_t *out_len)
{
    size_t n = 0;
    while (s[0] && s[1]) {
        int hi = hex_val(s[0]), lo = hex_val(s[1]);
        if (hi < 0 || lo < 0 || n >= max_len)
            return -1;
        out[n++] = (uint8_t)((hi << 4) | lo);
        s += 2;
    }
    if (s[0]) return -1;
    if (out_len) *out_len = n;
    return 0;
}

static int parse_mac_str(const char *s, uint8_t mac[6])
{
    unsigned int b[6];
    int i;
    if (sscanf(s, "%02x:%02x:%02x:%02x:%02x:%02x",
               &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
        return -1;
    for (i = 0; i < 6; i++)
        mac[i] = (uint8_t)b[i];
    return 0;
}

static char *trim(char *s)
{
    size_t n;
    while (*s && isspace((unsigned char)*s)) s++;
    n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
    return s;
}

/* A pool that all networks share, with room for one more entry: the same or one twice as large, which pool_fit ends. NULL without memory */
static void *pool_room(void *pool, int n, size_t size)
{
    void *more;
    if (n != 0 && (n < 16 || (n & (n - 1)) != 0))
        return pool;
    if (!(more = calloc(n ? 2 * (size_t)n : 16, size)) || !n)
        return more;
    memcpy(more, pool, (size_t)n * size);
    memset(pool, 0, (size_t)n * size);
    free(pool);
    return more;
}

/* Ends the growth: the memory not needed goes back */
static void *pool_fit(void *pool, int n, size_t size)
{
    void *less;
    if (!pool || !(less = malloc((size_t)n * size)))
        return pool;
    memcpy(less, pool, (size_t)n * size);
    memset(pool, 0, (size_t)n * size);
    free(pool);
    return less;
}

void lwac_auth_free(struct lwac_auth_db *db)
{
    if (db->dpsk)
        memset(db->dpsk, 0, (size_t)db->dpsk_total * sizeof(*db->dpsk));
    if (db->vgtk)
        memset(db->vgtk, 0, (size_t)db->vgtk_total * sizeof(*db->vgtk));
    free(db->dpsk);
    free(db->vgtk);
    free(db->spans);
    free(db->refused_at);
    memset(db, 0, sizeof(*db));
}

/* <id> <from>-<until> ... */
static void parse_times(struct lwac_auth_db *db, char *v)
{
    char *p;
    unsigned long id = strtoul(v, &p, 10);
    while (id > 0 && id <= 0xffff && *p == ' ') {
        unsigned long from = strtoul(p + 1, &p, 10), until;
        struct lwac_span *s;
        void *room;
        if (*p != '-')
            break;
        until = strtoul(p + 1, &p, 10);
        if (until <= from || !(room = pool_room(db->spans, db->span_count, sizeof(*s))))
            break;
        db->spans = room;
        s = &db->spans[db->span_count++];
        s->id = (uint16_t)id;
        s->from = (uint32_t)from;
        s->until = (uint32_t)until;
    }
}

int lwac_auth_load(struct lwac_auth_db *db, const char *path)
{
    FILE *fp;
    char line[1024];
    struct lwac_wlan_auth *cur = NULL;
    int idx = -1, d = 0, g = 0;

    lwac_auth_free(db);
    if (!path || !*path)
        return -1;
    fp = fopen(path, "r");
    if (!fp)
        return -1;

    while (fgets(line, sizeof(line), fp)) {
        char *eq, *k, *v, *p = trim(line);
        if (!*p || *p == '#')
            continue;
        if (strcmp(p, "[wlan]") == 0) {
            if (++idx >= LWAC_MAX_WLANS)
                break;
            cur = &db->wlans[idx];
            memset(cur, 0, sizeof(*cur));
            cur->used = 1;
            cur->gtk_id = 1;
            cur->igtk_id = 4;
            continue;
        }
        eq = strchr(p, '=');
        if (!eq) continue;
        *eq = '\0';
        k = trim(p);
        v = trim(eq + 1);
        if (!cur) {
            if (strcmp(k, "sta_profile") == 0) {
                db->profile = lwac_profile_from_str(v);
                db->has_profile = 1;
            } else if (strcmp(k, "ac_mac") == 0) {
                db->has_ac_mac = parse_mac_str(v, db->ac_mac) == 0;
            } else if (strcmp(k, "radar") == 0) { /* element, offset, bytes */
                struct lwac_radar_part *r = &db->radar[db->radar_count];
                unsigned el, off;
                size_t n = 0;
                char *hex = strrchr(v, ' ');
                if (db->radar_count < LWAC_RADAR_PARTS && hex && sscanf(v, "%u %u", &el, &off) == 2 && el < 256 && off < 65536 &&
                    parse_hex(hex + 1, r->v, sizeof(r->v), &n) == 0 && n > 0) {
                    r->element = (uint8_t)el;
                    r->off = (uint16_t)off;
                    r->len = (uint8_t)n;
                    db->radar_count++;
                }
            } else if (strcmp(k, "group_rekey") == 0) {
                db->group_rekey_s = (uint32_t)strtoul(v, NULL, 10);
            } else if (strcmp(k, "ft_secret") == 0) {
                size_t n = 0;
                if (parse_hex(v, db->ft_secret, sizeof(db->ft_secret), &n) == 0 && n == sizeof(db->ft_secret))
                    db->has_ft_secret = 1;
            } else if (strcmp(k, "ft_peer") == 0) {
                struct in_addr addr;
                if (db->ft_peer_count < LWAC_MAX_FT_PEERS && inet_pton(AF_INET, v, &addr) == 1)
                    db->ft_peers[db->ft_peer_count++] = addr.s_addr;
            } else if (strcmp(k, "blocked") == 0) {
                if (db->mac_count < LWAC_MAX_MACS && parse_mac_str(v, db->macs[db->mac_count]) == 0)
                    db->blocked_count = ++db->mac_count;
                if (!db->made)
                    db->always_count = db->blocked_count;
            } else if (strcmp(k, "made") == 0) {
                db->made = (uint32_t)strtoul(v, NULL, 10);
            } else if (strcmp(k, "times") == 0) {
                parse_times(db, v);
            } else if (strcmp(k, "refused_at") == 0) {
                /* Format: <mac>:<id> */
                uint8_t mac[6];
                struct lwac_refused_at *r;
                void *room;
                if (strlen(v) > 18 && v[17] == ':' && parse_mac_str(v, mac) == 0 &&
                    (room = pool_room(db->refused_at, db->refused_at_count, sizeof(*r)))) {
                    db->refused_at = room;
                    r = &db->refused_at[db->refused_at_count++];
                    memcpy(r->mac, mac, 6);
                    r->id = (uint16_t)atoi(v + 18);
                }
            } else if (strcmp(k, "radius") == 0) {
                /* Format: <address>:<port>:<secret> */
                char ip[16];
                unsigned int port;
                if (sscanf(v, "%15[0-9.]:%u:%63s", ip, &port, db->radius_secret) == 3) {
                    db->radius_ip_n = inet_addr(ip);
                    db->radius_port = (uint16_t)port;
                }
            }
            continue;
        }
        if (strcmp(k, "radio") == 0) cur->radio = (uint8_t)atoi(v);
        else if (strcmp(k, "wlan_id") == 0) cur->wlan_id = (uint16_t)atoi(v);
        else if (strcmp(k, "vlan") == 0) cur->vlan = (uint16_t)atoi(v);
        else if (strcmp(k, "mdid") == 0) {
            size_t n = 0;
            cur->has_mdid = parse_hex(v, cur->mdid, 2, &n) == 0 && n == 2;
        }
        else if (strcmp(k, "guest") == 0) cur->guest = atoi(v) != 0;
        else if (strcmp(k, "tunnel") == 0) cur->tunnel = atoi(v) != 0;
        else if (strcmp(k, "off_at") == 0) cur->off_at = (uint16_t)atoi(v);
        else if (strcmp(k, "rest") == 0) cur->rest = atoi(v) != 0;
        else if (strcmp(k, "akms") == 0) cur->akms = (uint16_t)atoi(v);
        else if (strcmp(k, "approved_only") == 0) {
            cur->approved_only = atoi(v) != 0;
            cur->approved_at = db->mac_count;
        }
        else if (strcmp(k, "approved") == 0) {
            if (db->mac_count < LWAC_MAX_MACS && parse_mac_str(v, db->macs[db->mac_count]) == 0) {
                db->mac_count++;
                cur->approved_count++;
            }
        }
        else if (strcmp(k, "before_key_vlan") == 0) cur->before_key_vlan = (uint16_t)atoi(v);
        else if (strcmp(k, "vgtk") == 0) {
            /* Format: <vlan>:<key id>:<gtk_hex> */
            unsigned int vl, id;
            char hx[33];
            size_t n = 0;
            uint8_t gtk[16];
            if (sscanf(v, "%u:%u:%32[0-9a-f]", &vl, &id, hx) == 3 && parse_hex(hx, gtk, 16, &n) == 0 && n == 16) {
                void *room = pool_room(db->vgtk, db->vgtk_total, sizeof(*db->vgtk));
                if (room) {
                    struct lwac_vlan_gtk *vg = &(db->vgtk = room)[db->vgtk_total++];
                    memcpy(vg->gtk, gtk, 16);
                    vg->vlan = (uint16_t)vl;
                    vg->gtk_id = (uint8_t)id;
                    cur->vgtk_count++;
                }
            }
        }
        else if (strcmp(k, "idle_timeout") == 0) cur->idle_timeout = (uint16_t)atoi(v);
        else if (strcmp(k, "bssid") == 0) parse_mac_str(v, cur->bssid);
        else if (strcmp(k, "ssid") == 0) {
            snprintf(cur->ssid, sizeof(cur->ssid), "%s", v);
            cur->ssid_len = (uint8_t)strlen(cur->ssid);
        } else if (strcmp(k, "akm") == 0) {
            if (strcmp(v, "open") == 0) cur->sec = LWAC_SEC_OPEN;
            else if (strcmp(v, "psk") == 0) cur->sec = LWAC_SEC_PSK;
            else if (strcmp(v, "sae") == 0) cur->sec = LWAC_SEC_SAE;
            else if (strcmp(v, "psk_sae") == 0) cur->sec = LWAC_SEC_PSK_SAE;
            else if (strcmp(v, "dpsk") == 0) cur->sec = LWAC_SEC_DPSK;
            else if (strcmp(v, "dot1x") == 0) cur->sec = LWAC_SEC_DOT1X;
        } else if (strcmp(k, "pmf") == 0) cur->pmf = (uint8_t)atoi(v);
        else if (strcmp(k, "pmk") == 0) {
            size_t n = 0;
            if (parse_hex(v, cur->pmk, 32, &n) == 0 && n == 32)
                cur->has_pmk = 1;
        } else if (strcmp(k, "ssid_hex") == 0) {
            /* As hex: a name or passphrase may begin or end with a space */
            size_t n = 0;
            if (parse_hex(v, (uint8_t *)cur->ssid, LWAC_MAX_SSID, &n) == 0) {
                cur->ssid[n] = '\0';
                cur->ssid_len = (uint8_t)n;
            }
        } else if (strcmp(k, "passphrase_hex") == 0) {
            size_t n = 0;
            if (parse_hex(v, (uint8_t *)cur->pass, LWAC_MAX_PASS, &n) == 0) {
                cur->pass[n] = '\0';
                cur->pass_len = (uint8_t)n;
            }
        } else if (strcmp(k, "passphrase") == 0) {
            snprintf(cur->pass, sizeof(cur->pass), "%s", v);
            cur->pass_len = (uint8_t)strlen(cur->pass);
        } else if (strcmp(k, "pt") == 0) {
            size_t n = 0;
            if (parse_hex(v, cur->pt, 64, &n) == 0 && n == 64)
                cur->has_pt = 1;
        } else if (strcmp(k, "gtk_id") == 0) cur->gtk_id = (uint8_t)atoi(v);
        else if (strcmp(k, "gtk") == 0) {
            size_t n = 0;
            if (parse_hex(v, cur->gtk, 16, &n) == 0 && n == 16)
                cur->has_gtk = 1;
        } else if (strcmp(k, "igtk_id") == 0) cur->igtk_id = (uint8_t)atoi(v);
        else if (strcmp(k, "igtk") == 0) {
            size_t n = 0;
            if (parse_hex(v, cur->igtk, 16, &n) == 0 && n == 16)
                cur->has_igtk = 1;
        } else if (strcmp(k, "rsn") == 0) {
            size_t n = 0;
            if (parse_hex(v, cur->rsn, sizeof(cur->rsn), &n) == 0)
                cur->rsn_len = (uint8_t)n;
        } else if (strcmp(k, "dpsk") == 0) {
            /* Format: <mac|*>:<vlan>:<pmk_hex>[:<up kbps>:<down kbps>] */
            char *c1 = strchr(v, ':'), *c2, *c3;
            if (c1) {
                struct lwac_dpsk_entry one, *de = &one;
                void *room;
                size_t n = 0;
                memset(&one, 0, sizeof(one));
                *c1++ = '\0';
                c2 = strchr(c1, ':');
                if (c2) {
                    *c2++ = '\0';
                    if (strcmp(v, "*") != 0 && parse_mac_str(v, de->mac) == 0)
                        de->has_mac = 1;
                    de->vlan = (uint16_t)atoi(c1);
                    de->up_kbps = de->down_kbps = 0;
                    c3 = strchr(c2, ':');
                    if (c3) {
                        *c3++ = '\0';
                        sscanf(c3, "%u:%u", &de->up_kbps, &de->down_kbps);
                    }
                    if (parse_hex(c2, de->pmk, 32, &n) == 0 && n == 32 && (room = pool_room(db->dpsk, db->dpsk_total, sizeof(one)))) {
                        db->dpsk = room;
                        db->dpsk[db->dpsk_total++] = one;
                        cur->dpsk_count++;
                    }
                }
            }
        }
    }
    fclose(fp);
    memset(line, 0, sizeof(line));
    db->dpsk = pool_fit(db->dpsk, db->dpsk_total, sizeof(*db->dpsk));
    db->vgtk = pool_fit(db->vgtk, db->vgtk_total, sizeof(*db->vgtk));
    db->spans = pool_fit(db->spans, db->span_count, sizeof(*db->spans));
    db->refused_at = pool_fit(db->refused_at, db->refused_at_count, sizeof(*db->refused_at));
    for (idx = 0; idx < LWAC_MAX_WLANS; idx++) {
        db->wlans[idx].dpsk = db->dpsk + d;
        db->wlans[idx].vgtk = db->vgtk + g;
        d += db->wlans[idx].dpsk_count;
        g += db->wlans[idx].vgtk_count;
    }
    /* Precompute PMK if passphrase given and PMK absent */
    for (idx = 0; idx < LWAC_MAX_WLANS; idx++) {
        struct lwac_wlan_auth *w = &db->wlans[idx];
        if (!w->used) continue;
        if (!w->has_pmk && w->pass_len > 0 && w->ssid_len > 0 &&
            (w->sec == LWAC_SEC_PSK || w->sec == LWAC_SEC_PSK_SAE)) {
            if (lwac_wpa_pmk(w->pass, (const uint8_t *)w->ssid, w->ssid_len, w->pmk) == 0)
                w->has_pmk = 1;
        }
        if (!w->has_pt && w->pass_len > 0 && w->ssid_len > 0 &&
            (w->sec == LWAC_SEC_SAE || w->sec == LWAC_SEC_PSK_SAE)) {
            if (lwac_sae_derive_pt((const uint8_t *)w->ssid, w->ssid_len,
                                   (const uint8_t *)w->pass, w->pass_len, NULL, 0, w->pt) == 0)
                w->has_pt = 1;
        }
        if (w->rsn_len == 0) {
            static const uint8_t rsn_psk[22] = {
                48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4,
                1, 0, 0x00, 0x0f, 0xac, 2, 0x00, 0x00
            };
            static const uint8_t rsn_psk_pmf[28] = {
                48, 26, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4,
                1, 0, 0x00, 0x0f, 0xac, 2, 0x80, 0x00,
                0x00, 0x00, 0x00, 0x0f, 0xac, 6
            };
            static const uint8_t rsn_sae[28] = {
                48, 26, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4,
                1, 0, 0x00, 0x0f, 0xac, 8, 0xc0, 0x00,
                0x00, 0x00, 0x00, 0x0f, 0xac, 6
            };
            static const uint8_t rsn_mixed[32] = {
                48, 30, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4,
                2, 0, 0x00, 0x0f, 0xac, 2, 0x00, 0x0f, 0xac, 8, 0x80, 0x00,
                0x00, 0x00, 0x00, 0x0f, 0xac, 6
            };
            if (w->sec == LWAC_SEC_PSK || w->sec == LWAC_SEC_DPSK) {
                if (w->pmf != 0) {
                    memcpy(w->rsn, rsn_psk_pmf, sizeof(rsn_psk_pmf));
                    w->rsn[20] = (w->pmf == 2) ? 0xc0 : 0x80;
                    w->rsn_len = sizeof(rsn_psk_pmf);
                } else {
                    memcpy(w->rsn, rsn_psk, sizeof(rsn_psk));
                    w->rsn_len = sizeof(rsn_psk);
                }
            } else if (w->sec == LWAC_SEC_SAE) {
                memcpy(w->rsn, rsn_sae, sizeof(rsn_sae));
                w->rsn_len = sizeof(rsn_sae);
            } else if (w->sec == LWAC_SEC_PSK_SAE) {
                memcpy(w->rsn, rsn_mixed, sizeof(rsn_mixed));
                w->rsn_len = sizeof(rsn_mixed);
            }
        }
    }
    return 0;
}

int lwac_auth_blocked(const struct lwac_auth_db *db, const uint8_t mac[6])
{
    int i;
    for (i = 0; i < db->always_count; i++)
        if (memcmp(db->macs[i], mac, 6) == 0)
            return 1;
    if (lwac_times_known(db))
        for (i = 0; i < db->refused_at_count; i++)
            if (memcmp(db->refused_at[i].mac, mac, 6) == 0)
                return lwac_times_in(db, db->refused_at[i].id);
    /* Without hours: a pause of just before the controller was lost. Not for good */
    if (lwac_times_known(db) && db->now - db->made >= LWAC_TIMES_DAYS * 86400u)
        return 0;
    for (i = db->always_count; i < db->blocked_count; i++)
        if (memcmp(db->macs[i], mac, 6) == 0)
            return 1;
    return 0;
}

/* Not before the clock is set. Past the days the controller wrote the hours of, those of a week are over: a device is let on, a network is on */
int lwac_times_known(const struct lwac_auth_db *db)
{
    return db->made && db->now >= db->made;
}

int lwac_times_in(const struct lwac_auth_db *db, uint16_t id)
{
    int i;
    for (i = 0; i < db->span_count; i++)
        if (db->spans[i].id == id && db->now >= db->spans[i].from && db->now < db->spans[i].until)
            return 1;
    return 0;
}

/* 0 for a blocked device, and for one that a network with an approved list does not name */
int lwac_auth_admits(const struct lwac_auth_db *db, const struct lwac_wlan_auth *w, const uint8_t mac[6])
{
    int i;
    if (lwac_auth_blocked(db, mac))
        return 0;
    if (!w->approved_only)
        return 1;
    for (i = 0; i < w->approved_count; i++)
        if (memcmp(db->macs[w->approved_at + i], mac, 6) == 0)
            return 1;
    return 0;
}

struct lwac_wlan_auth *lwac_auth_find_bssid(struct lwac_auth_db *db, const uint8_t bssid[6])
{
    int i;
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        if (db->wlans[i].used && memcmp(db->wlans[i].bssid, bssid, 6) == 0)
            return &db->wlans[i];
    }
    return NULL;
}

struct lwac_wlan_auth *lwac_auth_find_id(struct lwac_auth_db *db, uint8_t radio, uint16_t wlan_id)
{
    int i;
    for (i = 0; i < LWAC_MAX_WLANS; i++) {
        if (db->wlans[i].used && db->wlans[i].radio == radio && db->wlans[i].wlan_id == wlan_id)
            return &db->wlans[i];
    }
    return NULL;
}
