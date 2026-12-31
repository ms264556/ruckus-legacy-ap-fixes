/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * listed_wifi.h - lets an isolated WiFi client reach the WiFi devices of its
 * allowed list that are on the same AP.
 *
 * The bridge refuses every frame between an isolated client port (mode 3) and
 * another client port before it asks br_ci.ko for the list, so a listed device
 * is reached over the wire only.  That refusal stays as it is: this file sends
 * a copy of the frame, and only for a pair of devices the list allows and the
 * controller has named (listed_wifi, below).  Without a name, or with anything
 * unknown, every frame goes the firmware's way alone.
 *
 * The bridge calls the DNAT hook once for every frame that comes in, after its
 * checks on the sender and after the guest redirect.  A frame that hook keeps
 * or drops is not copied.
 *
 *   unicast          to the port the bridge learned the receiver on
 *   ARP, IPv6 ND     a listed sender: to the ports whose list has it;
 *                    else one copy to each listed device, in its own name
 *
 * A listed device on the isolated network itself: br_ci.ko takes every frame of a
 * listed address that comes in there for one of a client that imitates the
 * gateway, so the device cannot even get an address.  Its frames are let in when
 * the controller names it (listed_wifi, below).
 *
 * There are no kernel headers: a set of offsets is used only after the kernel's
 * own instructions show each one.  The including file defines lw_layouts[].
 */
#ifndef LISTED_WIFI_H
#define LISTED_WIFI_H

#define LW_BUCKETS 256
#define LW_PORTS 32
#define LW_ATOMIC 0x20u

/* The same on every kernel, shown by the proofs too */
#define PORT_BRIDGE 0
#define PORT_DEV    4
#define PORT_STATE  17
#define FDB_DST     8

typedef void *(*lw_hook_fn)(void *skb, void *extra);
extern lw_hook_fn rks_dnat_in_handler_hook __attribute__((weak));
extern lw_hook_fn br_dnat_in_handler_hook __attribute__((weak));
extern int (*aspoof_filter_hook)(void *skb) __attribute__((weak));
extern int (*br_pif_inspection_hook)(void *, unsigned long, unsigned long, unsigned long) __attribute__((weak));
extern int (*br_ci_filter_hook)(void *, void *, unsigned long, unsigned long) __attribute__((weak));
extern void synchronize_net(void) __attribute__((weak));

static const struct lw_layout *lw;
static lw_hook_fn *lw_slot, lw_next;
static int (*lw_inlist)(const char *dev, const u8 *mac, u32 vlan);
static void *(*lw_fdb_get)(void *bridge, unsigned long a, unsigned long b);
static void *(*lw_copy)(const void *skb, u32 gfp);
static int (*lw_xmit)(void *skb);

#define LW_PTR(p, off) (*(void **)((u8 *)(p) + (off)))
#define LW_U32(p, off) (*(u32 *)((u8 *)(p) + (off)))
#define LW_U16(p, off) (*(u16 *)((u8 *)(p) + (off)))
#define LW_U8(p, off)  (*((u8 *)(p) + (off)))

static u8 *lw_mac(const void *skb)
{
    return lw->head ? (u8 *)LW_PTR(skb, lw->head) + LW_U16(skb, lw->mac_header)
                    : (u8 *)LW_PTR(skb, lw->mac_header);
}

/* The MAC header, when at least `need` bytes from it are in the linear part. */
static u8 *lw_frame(const void *skb, u32 need)
{
    u8 *mac = lw_mac(skb), *data = (u8 *)LW_PTR(skb, lw->data);
    u32 len = LW_U32(skb, lw->len), paged = LW_U32(skb, lw->data_len);

    if (!mac || mac > data || (u32)(data - mac) != 14 || paged > len)
        return 0;
    return mac + need <= data + (len - paged) ? mac : 0;
}

/* 2 or 3 when port is a forwarding client port, else 0. */
static u32 lw_mode(const void *port)
{
    const char *n;
    u32 mode;

    if (!port || LW_U8(port, PORT_STATE) != 3)
        return 0;
    n = (const char *)LW_PTR(port, PORT_DEV);
    if (!n || n[0] != 'w' || n[1] != 'l' || n[2] != 'a' || n[3] != 'n')
        return 0;
    mode = lw->mode_word ? LW_U32(port, lw->mode) : LW_U8(port, lw->mode);
    return mode == 2 || mode == 3 ? mode : 0;
}

/* br_ci.ko answers 0 for a listed address, and 1 to 4 for every other case. */
static int lw_listed(const void *port, const u8 *mac, u32 vlan)
{
    return lw_inlist((const char *)LW_PTR(port, PORT_DEV), mac, vlan) == 0;
}

static int lw_one_network(const void *in, const void *out);
static int lw_named(const u8 *mac);

/* A device this port's network lists and the controller has named. */
static int lw_reach(const void *port, const u8 *mac, u32 vlan)
{
    return lw_named(mac) && lw_listed(port, mac, vlan);
}

/*
 * Whether the bridge refuses a frame between these ports and the lists allow it:
 * each isolated network must list the device at the other end, and between two
 * clients of one network either of them.  `to` is 0 for "whoever is on out".
 * The two radios of a network are two ports: one network when the controller says so.
 */
static int lw_allowed(const void *in, const void *out, const u8 *from, const u8 *to, u32 vlan)
{
    u32 i = lw_mode(in), o = lw_mode(out);

    if (!i || !o || (i != 3 && o != 3))
        return 0;
    if (in == out || (i == 3 && o == 3 && lw_one_network(in, out)))
        return (lw_reach(in, from, vlan) && lw_reach(out, from, vlan)) ||
               (to && lw_reach(in, to, vlan) && lw_reach(out, to, vlan));
    if (i == 3 && !(to && lw_reach(in, to, vlan)))
        return 0;
    return o != 3 || lw_reach(out, from, vlan);
}

static void lw_send(const void *skb, void *port, const u8 *to)
{
    void *copy = lw_copy(skb, LW_ATOMIC);
    u8 *m;
    u32 i;

    if (!copy)
        return;
    if (to) {
        m = lw_mac(copy);
        for (i = 0; i < 6; i++)
            m[i] = to[i];
    }
    LW_PTR(copy, lw->dev) = LW_PTR(port, PORT_DEV);
    lw_xmit(copy);
}

/* ARP, or an IPv6 neighbour solicitation or advertisement */
static int lw_resolves(const void *skb, const u8 *m)
{
    if (m[12] == 0x08 && m[13] == 0x06)
        return 1;
    return m[12] == 0x86 && m[13] == 0xdd && lw_frame(skb, 55) &&
           m[20] == 58 && (m[54] == 135 || m[54] == 136);
}

static u32 lw_fdb_vlan(const void *f)
{
    return lw->fdb_vlan_word ? LW_U32(f, lw->fdb_vlan) : LW_U16(f, lw->fdb_vlan);
}

/* A broadcast: walks the devices the bridge knows, in softirq under its RCU lock. */
static void lw_group(const void *skb, void *in, const u8 *from, u32 vlan)
{
    void **bucket = (void **)((u8 *)LW_PTR(in, PORT_BRIDGE) + lw->hash);
    void *whole[LW_PORTS], *f, *out;
    u32 i, k, n = 0;
    const u8 *to;

    for (i = 0; i < LW_BUCKETS; i++)
        for (f = bucket[i]; f; f = LW_PTR(f, 0)) {
            out = LW_PTR(f, FDB_DST);
            to = (u8 *)f + lw->fdb_mac;
            if (!out || (LW_U8(f, lw->fdb_local) & 1) || lw_fdb_vlan(f) != vlan ||
                !lw_mode(out) || mg_same(to, from))
                continue;
            for (k = 0; k < n && whole[k] != out; k++)
                ;
            if (k < n)
                continue;           /* this port already has the frame */
            if (n < LW_PORTS && lw_allowed(in, out, from, 0, vlan)) {
                whole[n++] = out;
                lw_send(skb, out, 0);
            } else if (lw_allowed(in, out, from, to, vlan))
                lw_send(skb, out, to);
        }
}

static u32 lw_vlan(const void *skb)
{
    return lw->vlan_shift ? LW_U16(skb, lw->vlan) >> lw->vlan_shift
                          : LW_U16(skb, lw->vlan) & 0xfffu;
}

static void *lw_lookup(void *in, const u8 *mac, u32 vlan)
{
    void *f = lw->addr_first ? lw_fdb_get(LW_PTR(in, PORT_BRIDGE), (unsigned long)mac, vlan)
                             : lw_fdb_get(LW_PTR(in, PORT_BRIDGE), vlan, (unsigned long)mac);

    return f && !(LW_U8(f, lw->fdb_local) & 1) && lw_fdb_vlan(f) == vlan ? f : 0;
}

static void lw_input(const void *skb)
{
    void *dev = LW_PTR(skb, lw->dev), *in, *f, *out;
    const u8 *m = lw_frame(skb, 14);
    u32 vlan;

    if (!dev || !m || (m[6] & 1))
        return;
    in = LW_PTR(dev, lw->dev_port);
    if (!in || LW_PTR(in, PORT_DEV) != dev || !lw_mode(in))
        return;
    vlan = lw_vlan(skb);
    if (m[0] & 1) {
        if (lw_resolves(skb, m))
            lw_group(skb, in, m + 6, vlan);
        return;
    }
    f = lw_lookup(in, m, vlan);
    if (!f)
        return;
    out = LW_PTR(f, FDB_DST);
    if (out && lw_allowed(in, out, m + 6, m, vlan))
        lw_send(skb, out, 0);
}

/*
 * The controller names the devices, which switches this file on for them.  On its
 * own isolated network the firmware refuses a listed device's frames, and nothing
 * in the kernel tells it from a client that uses the gateway's address, so only
 * the controller can.  It does so by the module parameter
 * listed_wifi: addresses as 12 hex digits, one after the other.  Behind them it
 * names the ports of one isolated network, "wlan2=wlan34".  Without it, or after a
 * text that is no such list, every device stays refused and every port is a
 * network of its own.
 */
#define LW_DEVICES 64
#define LW_PAIRS 32
static struct { u32 n, pairs; u8 mac[LW_DEVICES][6], pair[LW_PAIRS][2]; } lw_devices[2];
static volatile u32 lw_devices_now;

static int lw_hex(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 :
           c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* The number of "wlan0" to "wlan255", with *end behind it; -1 for another name */
static int lw_wlan(const char *n, const char **end)
{
    int v = 0, digits = 0;

    if (n[0] != 'w' || n[1] != 'l' || n[2] != 'a' || n[3] != 'n')
        return -1;
    for (n += 4; *n >= '0' && *n <= '9' && digits < 4; n++, digits++)
        v = v * 10 + *n - '0';
    *end = n;
    return digits && v < 256 ? v : -1;
}

static int lw_one_network(const void *in, const void *out)
{
    const char *e, *g;
    int a = lw_wlan((const char *)LW_PTR(in, PORT_DEV), &e), b = lw_wlan((const char *)LW_PTR(out, PORT_DEV), &g);
    u32 l = lw_devices_now, i;

    if (a < 0 || b < 0 || *e || *g)
        return 0;
    for (i = 0; i < lw_devices[l].pairs; i++) {
        const u8 *p = lw_devices[l].pair[i];

        if ((p[0] == a && p[1] == b) || (p[0] == b && p[1] == a))
            return 1;
    }
    return 0;
}

/* Called for one writer at a time; a frame in flight sees the old list or the new one. */
static int lw_set_devices(const char *val)
{
    u32 next = lw_devices_now ^ 1, digits = 0, pairs = 0;
    int h, a, bad = !val;
    u8 *m = lw_devices[next].mac[0];

    for (; !bad && *val && *val != '\n'; val++) {
        if (*val == ' ' || *val == ',')
            continue;
        if (*val == 'w') {
            a = lw_wlan(val, &val);
            h = a >= 0 && *val == '=' ? lw_wlan(val + 1, &val) : -1;
            if (h < 0 || h == a || pairs >= LW_PAIRS || (*val && *val != ' ' && *val != ',' && *val != '\n')) {
                bad = 1;
                break;
            }
            lw_devices[next].pair[pairs][0] = a;
            lw_devices[next].pair[pairs++][1] = h;
            val--;
            continue;
        }
        h = lw_hex(*val);
        if (h < 0 || digits >= LW_DEVICES * 12)
            bad = 1;
        else {
            m[digits / 2] = digits & 1 ? m[digits / 2] | h : h << 4;
            digits++;
        }
    }
    bad |= digits % 12 != 0;
    lw_devices[next].n = bad ? 0 : digits / 12;
    lw_devices[next].pairs = bad ? 0 : pairs;
    __asm__ __volatile__("" : : : "memory");
    lw_devices_now = next;
    if (synchronize_net)
        synchronize_net();          /* nobody reads the old list when it is filled again */
    return bad ? -22 : 0;
}

static u32 lw_put_wlan(char *b, u32 v)
{
    u32 n = 4;

    b[0] = 'w'; b[1] = 'l'; b[2] = 'a'; b[3] = 'n';
    if (v > 99)
        b[n++] = '0' + v / 100;
    if (v > 9)
        b[n++] = '0' + v / 10 % 10;
    b[n++] = '0' + v % 10;
    return n;
}

static int lw_get_devices(char *buffer)
{
    static const char hex[] = "0123456789abcdef";
    u32 l = lw_devices_now, i, k, n = 0;

    for (i = 0; i < lw_devices[l].n; i++) {
        if (i)
            buffer[n++] = ' ';
        for (k = 0; k < 6; k++) {
            buffer[n++] = hex[lw_devices[l].mac[i][k] >> 4];
            buffer[n++] = hex[lw_devices[l].mac[i][k] & 15];
        }
    }
    for (i = 0; i < lw_devices[l].pairs; i++) {
        if (n)
            buffer[n++] = ' ';
        n += lw_put_wlan(buffer + n, lw_devices[l].pair[i][0]);
        buffer[n++] = '=';
        n += lw_put_wlan(buffer + n, lw_devices[l].pair[i][1]);
    }
    buffer[n] = 0;
    return n;
}

static int lw_named(const u8 *mac)
{
    u32 l = lw_devices_now, i;

    for (i = 0; i < lw_devices[l].n; i++)
        if (mg_same(lw_devices[l].mac[i], mac))
            return 1;
    return 0;
}

/* The MAC header of a frame that a named device sends on an isolated network listing it, else 0. */
static const u8 *lw_own(const void *skb)
{
    void *dev = skb ? LW_PTR(skb, lw->dev) : 0, *in;
    const u8 *m = dev ? lw_frame(skb, 14) : 0;

    if (!m || (m[6] & 1) || !lw_named(m + 6))
        return 0;
    in = LW_PTR(dev, lw->dev_port);
    if (!in || LW_PTR(in, PORT_DEV) != dev || lw_mode(in) != 3)
        return 0;
    return lw_listed(in, m + 6, lw_vlan(skb)) ? m : 0;
}

/* Whether a frame br_ci.ko took for an imitation comes from such a device. */
static int lw_genuine(const void *skb)
{
    const u8 *m = lw_own(skb);
    u32 i, port;

    if (!m)
        return 0;
    /* what the firmware refuses from any client: answers of a DHCP, DNS or HSRP server */
    if (m[12] == 0x08 && m[13] == 0x00) {
        if (!lw_frame(skb, 34))
            return 0;
        i = 14 + (m[14] & 15) * 4u;
        if (m[23] == 17) {
            if (!lw_frame(skb, i + 2))
                return 0;
            port = m[i] * 256u + m[i + 1];
            if (port == 67 || port == 53 || port == 1985)
                return 0;
        }
    }
    return 1;
}

/* Its ARP, which br_ci.ko and pif.ko drop for the same reason: to all, or to a listed address. */
static int lw_own_arp(const void *skb)
{
    const u8 *m = lw_own(skb);
    void *in;

    if (!m || m[12] != 0x08 || m[13] != 0x06)
        return 0;
    in = LW_PTR(LW_PTR(skb, lw->dev), lw->dev_port);
    return (m[0] & 1) || lw_listed(in, m, lw_vlan(skb));
}

static int (*lw_next_spoof)(void *skb);
static int (*lw_next_inspect)(void *skb, unsigned long b, unsigned long c, unsigned long d);
static int (*lw_next_filter)(void *skb, void *out, unsigned long c, unsigned long d);

/* 0 drops the frame */
static int lw_spoof(void *skb)
{
    return lw_next_spoof(skb) || lw_genuine(skb);
}

/* 0 lets it go on */
static int lw_inspect(void *skb, unsigned long b, unsigned long c, unsigned long d)
{
    return lw_own_arp(skb) ? 0 : lw_next_inspect(skb, b, c, d);
}

/* 0 keeps it from this port; the kernel has refused every client port of an isolated one before */
static int lw_filter(void *skb, void *out, unsigned long c, unsigned long d)
{
    return lw_next_filter(skb, out, c, d) || (out && !lw_mode(out) && lw_own_arp(skb));
}

static void *lw_dnat(void *skb, void *extra)
{
    if (lw_next)
        skb = lw_next(skb, extra);
    if (skb && lw_devices[lw_devices_now].n)
        lw_input(skb);
    return skb;
}

static int lw_has_word(const char *f, u32 w)
{
    const u32 *p = (const u32 *)kallsyms_lookup_name(f);
    u32 i;

    for (i = 0; p && i < 300; i++)
        if (p[i] == w)
            return 1;
    return 0;
}

static const struct lw_layout *lw_find_layout(void)
{
    const char *deliver = kallsyms_lookup_name("should_deliver") ? "should_deliver" : "br_forward";
    u32 i, k;

    for (i = 0; i < sizeof(lw_layouts) / sizeof(lw_layouts[0]); i++) {
        const struct lw_layout *l = &lw_layouts[i];

        for (k = 0; k < LW_PROOFS; k++) {
            u32 in = l->proof[k].in;

            if (l->proof[k].word &&
                !lw_has_word(in == LW_COPY ? "skb_copy" : in == LW_FINISH ? "br_handle_frame_finish" :
                             in == LW_DELIVER ? deliver : l->lookup, l->proof[k].word))
                break;
        }
        if (k == LW_PROOFS)
            return l;
    }
    return 0;
}

/* Returns 1 when the rule is on, 0 when this firmware is not one it knows. */
static int lw_start(void)
{
    lw_slot = 0;
    if (!kallsyms_lookup_name || !synchronize_net)
        return 0;
    lw_inlist = (void *)kallsyms_lookup_name("br_ciwl_is_srcmac_inlist");
    lw_fdb_get = (void *)kallsyms_lookup_name("__br_fdb_get");
    lw_copy = (void *)kallsyms_lookup_name("skb_copy");
    lw_xmit = (void *)kallsyms_lookup_name("br_dev_queue_push_xmit");
    lw = lw_find_layout();
    if (!lw_inlist || !lw_fdb_get || !lw_copy || !lw_xmit || !lw)
        return 0;
    if (&rks_dnat_in_handler_hook)
        lw_slot = &rks_dnat_in_handler_hook;
    else if (&br_dnat_in_handler_hook)
        lw_slot = &br_dnat_in_handler_hook;
    else
        return 0;
    lw_next = *lw_slot;
    *lw_slot = lw_dnat;
    if (&aspoof_filter_hook && aspoof_filter_hook && &br_ci_filter_hook && br_ci_filter_hook) {
        lw_next_spoof = aspoof_filter_hook;
        lw_next_filter = br_ci_filter_hook;
        if (&br_pif_inspection_hook && br_pif_inspection_hook) {
            lw_next_inspect = br_pif_inspection_hook;
            br_pif_inspection_hook = lw_inspect;
        }
        br_ci_filter_hook = lw_filter;
        aspoof_filter_hook = lw_spoof;
    }
    printk("listed-wifi: active\n");
    return 1;
}

static void lw_stop(void)
{
    if (!lw_slot)
        return;
    if (*lw_slot == lw_dnat)
        *lw_slot = lw_next;
    if (&aspoof_filter_hook && aspoof_filter_hook == lw_spoof)
        aspoof_filter_hook = lw_next_spoof;
    if (&br_ci_filter_hook && br_ci_filter_hook == lw_filter)
        br_ci_filter_hook = lw_next_filter;
    if (&br_pif_inspection_hook && br_pif_inspection_hook == lw_inspect)
        br_pif_inspection_hook = lw_next_inspect;
    lw_slot = 0;
    synchronize_net();              /* no CPU is still in the hook */
}

#endif /* LISTED_WIFI_H */
