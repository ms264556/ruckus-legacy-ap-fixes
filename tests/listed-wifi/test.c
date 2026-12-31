// SPDX-License-Identifier: MIT
/*
 * test.c - runs a module's own listed-wifi rule on a made-up bridge, in user space.
 *
 * Built once for each CPU type with -DMODULE="<src/<arch>/wlanpatch.c>", and run
 * under qemu.  The kernel and br_ci.ko are played by the functions below; frames,
 * ports and forwarding entries are laid out with each of the module's own layouts.
 */
#define init_module module_init_fn
#define cleanup_module module_exit_fn
#include MODULE

#include <stdio.h>
#include <string.h>

volatile unsigned long jiffies;
static u32 code[4][64];
static int failures, no_list_fn;
static const struct lw_layout *l;

int printk(const char *fmt, ...) { (void)fmt; return 0; }
void synchronize_net(void) { }

#if defined(__mips__) || defined(__powerpc__)
int param_set_ulong(const char *v, struct kernel_param *k) { (void)v; (void)k; return 0; }
int param_get_ulong(char *b, struct kernel_param *k) { (void)b; (void)k; return 0; }
#elif defined(HAS_DRIVER)
const struct kernel_param_ops param_ops_ulong;
#endif

static void check(int ok, const char *what)
{
    if (!ok) { failures++; printf("FAIL %s\n", what); }
}

/* ---- the bridge: ports, forwarding table, lists ---- */
enum { ETH, OPEN, ISO, ISO2, GUEST, HOST, BLOCKED, PORTS };
static const char *const names[PORTS] = { "eth0", "wlan0", "wlan1", "wlan2", "wlan3", "wlan4", "wlan5" };
static const u8 modes[PORTS] = { 0, 2, 3, 3, 3, 1, 3 };
static u8 bridge[2048], dev[PORTS][1024], port[PORTS][1400], fdb[16][64];
static u32 devices;
/* the lists: port, address; ISO and ISO2 have one, GUEST has none */
static struct { int port; u8 mac[6]; } list[8];
static u32 listed;

static u8 *mac(u8 n) { static u8 m[4][6]; static u32 i; u8 *r = m[i++ & 3]; memset(r, 0, 6); r[0] = 2; r[5] = n; return r; }

static int inlist(const char *name, const u8 *m, u32 vlan)
{
    u32 i;
    int has = 0;
    (void)vlan;
    for (i = 0; i < listed; i++)
        if (!strcmp(names[list[i].port], name)) {
            has = 1;
            if (!memcmp(list[i].mac, m, 6)) return 0;
        }
    return has ? 1 : 2;
}

static void put(void *p, u32 off, u32 v, int word)
{
    if (word) memcpy((u8 *)p + off, &v, 4); else { u16 h = v; memcpy((u8 *)p + off, &h, 2); }
}

static void device(u8 n, int on, u32 vlan, int local)
{
    u8 *f = fdb[devices++];
    void **bucket = (void **)(bridge + l->hash) + (n & 3) * 85;

    memset(f, 0, 64);
    *(void **)f = *bucket;
    *(void **)(f + FDB_DST) = port[on];
    memcpy(f + l->fdb_mac, mac(n), 6);
    f[l->fdb_local] = local;
    put(f, l->fdb_vlan, vlan, l->fdb_vlan_word);
    *bucket = f;
}

static void *fdb_get(void *b, unsigned long x, unsigned long y)
{
    const u8 *m = (const u8 *)(l->addr_first ? x : y);
    u32 vlan = l->addr_first ? y : x, i;

    check(b == bridge, "the frame's own bridge is searched");
    for (i = 0; i < devices; i++)
        if (!memcmp(fdb[i] + l->fdb_mac, m, 6) && lw_fdb_vlan(fdb[i]) == vlan) return fdb[i];
    return 0;
}

/* ---- frames ---- */
struct frame { u8 skb[400], buf[160]; };
static struct frame in, sent[32];
static u32 sends;
static int taken;
static int next_calls;

static void bind(struct frame *f)
{
    *(void **)(f->skb + l->data) = f->buf + 16 + 14;
    if (l->head) { *(void **)(f->skb + l->head) = f->buf; put(f->skb, l->mac_header, 16, 0); }
    else *(void **)(f->skb + l->mac_header) = f->buf + 16;
}
static void *copy(const void *skb, u32 gfp)
{
    struct frame *f = &sent[sends];
    check(skb == in.skb && gfp == 0x20, "the frame itself is copied, without sleeping");
    memcpy(f, &in, sizeof(in)); bind(f);
    return f->skb;
}
static int xmit(void *skb) { check(skb == sent[sends].skb, "only the copy is sent"); sends++; return 0; }
static void *firmware_dnat(void *skb, void *extra) { (void)extra; next_calls++; return taken ? 0 : skb; }

/* br_ci.ko: on an isolated port every listed sender is an imitation */
static int firmware_spoof(void *skb)
{
    void *d = LW_PTR(skb, l->dev);
    u32 i, p = 0;
    for (i = 0; i < PORTS; i++) if (d == dev[i]) p = i;
    return modes[p] != 3 || inlist(names[p], ((struct frame *)skb)->buf + 22, 1) != 0;
}
int (*aspoof_filter_hook)(void *) = firmware_spoof;
/* its ARP check, in pif.ko's hook (0 lets it go on) and in its own (0 refuses the port) */
static int firmware_inspect(void *skb, unsigned long b, unsigned long c, unsigned long d)
{
    (void)c; (void)d;
    check(b == 77, "the inspection gets the bridge's own arguments");
    return ((struct frame *)skb)->buf[16 + 13] == 6 && !firmware_spoof(skb);
}
static int firmware_filter(void *skb, void *out, unsigned long c, unsigned long d)
{
    (void)out; (void)c; (void)d;
    return ((struct frame *)skb)->buf[16 + 13] == 6 ? firmware_spoof(skb) : 0;
}
int (*br_pif_inspection_hook)(void *, unsigned long, unsigned long, unsigned long) = firmware_inspect;
int (*br_ci_filter_hook)(void *, void *, unsigned long, unsigned long) = firmware_filter;
lw_hook_fn rks_dnat_in_handler_hook = firmware_dnat, br_dnat_in_handler_hook = firmware_dnat;

unsigned long kallsyms_lookup_name(const char *n)
{
    if (!strcmp(n, "skb_copy")) return lw ? (unsigned long)copy : (unsigned long)code[0];
    if (!strcmp(n, "br_handle_frame_finish")) return (unsigned long)code[1];
    if (!strcmp(n, "should_deliver")) return (unsigned long)code[2];
    if (l && !strcmp(n, l->lookup) && strcmp(n, "__br_fdb_get")) return (unsigned long)code[3];
    if (!strcmp(n, "__br_fdb_get")) return (unsigned long)code[3];
    if (!strcmp(n, "br_dev_queue_push_xmit")) return (unsigned long)xmit;
    if (!strcmp(n, "br_ciwl_is_srcmac_inlist") && !no_list_fn) return (unsigned long)inlist;
    return 0;
}

enum { DATA, ARP, NS, RA, MDNS };
/* Puts one frame from device `from` into the bridge on port p; returns the copies sent. */
static u32 frame(int p, u8 from, u8 to, int kind, u32 vlan)
{
    u8 before[sizeof(in)], *m = in.buf + 16;
    void *extra = 0;
    u32 n = 100;

    memset(&in, 0, sizeof(in)); sends = 0;
    bind(&in);
    if (to) memcpy(m, mac(to), 6); else memset(m, 0xff, 6);
    memcpy(m + 6, mac(from), 6);
    m[12] = 8;
    if (kind == ARP) { m[13] = 6; n = 42; }
    if (kind == NS || kind == RA) { m[12] = 0x86; m[13] = 0xdd; m[20] = 58; m[54] = kind == NS ? 135 : 134; if (!to) m[0] = m[1] = 0x33; }
    if (kind == MDNS) { m[0] = 1; m[1] = 0; m[2] = 0x5e; m[3] = m[4] = 0; m[5] = 0xfb; }
    put(in.skb, l->len, n - 14, 1);
    *(void **)(in.skb + l->dev) = dev[p];
    put(in.skb, l->vlan, l->vlan_shift ? vlan << l->vlan_shift : vlan, 0);
    memcpy(before, &in, sizeof(in));
    check(lw_slot && (*lw_slot)(in.skb, &extra) == (taken ? 0 : (void *)in.skb), "the frame goes on as before");
    check(!memcmp(before, &in, sizeof(in)), "the frame itself is not changed");
    return sends;
}
/* Whether the bridge takes the last frame in; udp: its source port */
static int let_in(u32 udp)
{
    u8 *m = in.buf + 16;
    if (udp) { m[13] = 0; m[14] = 0x45; m[23] = 17; m[34] = udp >> 8; m[35] = udp; }
    return aspoof_filter_hook(in.skb);
}
/* Whether both ARP checks let the last frame out of this port */
static int arp_goes(int out)
{
    return !br_pif_inspection_hook(in.skb, 77, 0, 0) && br_ci_filter_hook(in.skb, port[out], 0, 0);
}
static int went(u32 i, int p, u8 to)
{
    return i < sends && *(void **)(sent[i].skb + l->dev) == dev[p] &&
           !memcmp(sent[i].buf + 16, to ? mac(to) : (const u8 *)"\xff\xff\xff\xff\xff\xff", 6);
}
static int any(int p, u8 to) { u32 i, n = 0; for (i = 0; i < sends; i++) n += went(i, p, to); return n == 1; }

static int start(void)
{
#ifdef HAS_DRIVER
    static u32 driver[64];
    wlan_base = (unsigned long)driver; wlan_size = sizeof(driver);
#endif
    lw = 0;
    return module_init_fn();
}
static int on(void) { return rks_dnat_in_handler_hook != firmware_dnat; }

/* devices: 1 wired, 2 printer on OPEN, 3 other on OPEN, 4 and 5 on ISO, 6 on ISO2, 7 and 8 guests, 9 the AP */
static void world(void)
{
    u32 i;

    devices = listed = 0;
    memset(bridge, 0, sizeof(bridge)); memset(dev, 0, sizeof(dev)); memset(port, 0, sizeof(port));
    for (i = 0; i < PORTS; i++) {
        strcpy((char *)dev[i], names[i]);
        *(void **)(dev[i] + l->dev_port) = port[i];
        *(void **)(port[i] + PORT_BRIDGE) = bridge;
        *(void **)(port[i] + PORT_DEV) = dev[i];
        port[i][PORT_STATE] = i == BLOCKED ? 4 : 3;
        if (l->mode_word) put(port[i], l->mode, modes[i], 1); else port[i][l->mode] = modes[i];
    }
    device(1, ETH, 1, 0); device(2, OPEN, 1, 0); device(3, OPEN, 1, 0); device(4, ISO, 1, 0); device(5, ISO, 1, 0);
    device(6, ISO2, 1, 0); device(7, GUEST, 1, 0); device(8, GUEST, 1, 0); device(9, OPEN, 1, 1);
}
static int naming = 1;                                          /* the controller names what it lists */
static void name_listed(void)
{
    char t[256]; u32 i, k, n = 0;

    for (i = 0; i < listed; i++) for (k = 0; k < 6; k++) n += sprintf(t + n, "%02x", list[i].mac[k]);
    t[n] = 0;
    check(lw_param_set(t, 0) == 0, "the listed devices are named");
}
static void allow(int p, u8 n) { list[listed].port = p; memcpy(list[listed++].mac, mac(n), 6); if (naming) name_listed(); }

static void silent(const char *what)
{
    static const u8 who[][2] = { { OPEN, 2 }, { OPEN, 3 }, { ISO, 4 }, { ISO, 5 }, { ISO2, 6 }, { GUEST, 7 }, { GUEST, 8 }, { ETH, 1 } };
    u32 a, b, k, n = 0;
    for (a = 0; a < 8; a++) {
        for (b = 0; b < 8; b++) if (a != b) for (k = DATA; k <= RA; k++) n += frame(who[a][0], who[a][1], who[b][1], k, 1);
        for (k = ARP; k <= MDNS; k++) n += frame(who[a][0], who[a][1], 0, k, 1);
    }
    check(n == 0, what);
}

/* Each of the three checks answers as the firmware's own does, for every sender, receiver, kind and port. */
static void same(const char *what)
{
    static const u8 who[][2] = { { OPEN, 2 }, { OPEN, 3 }, { ISO, 4 }, { ISO, 5 }, { ISO2, 6 }, { GUEST, 7 }, { ETH, 1 } };
    u32 a, b, k, p, bad = 0;

    for (a = 0; a < 7; a++) for (b = 0; b <= 9; b++) for (k = DATA; k <= MDNS; k++) {
        frame(who[a][0], who[a][1], b, k, 1);
        bad += aspoof_filter_hook(in.skb) != firmware_spoof(in.skb);
        bad += br_pif_inspection_hook(in.skb, 77, 0, 0) != firmware_inspect(in.skb, 77, 0, 0);
        for (p = 0; p < PORTS; p++) bad += br_ci_filter_hook(in.skb, port[p], 1, 0) != firmware_filter(in.skb, port[p], 1, 0);
    }
    check(!bad, what);
}

static void test_layout(void)
{
    u32 i, k;

    for (i = 0; i < LW_PROOFS; i++) {
        memset(code, 0, sizeof(code));
        for (k = 0; k < LW_PROOFS; k++) if (k != i) code[l->proof[k].in][3 + k] = l->proof[k].word;
        for (k = 0; k < LW_PROOFS; k++) if (k != i && l->proof[k].word == l->proof[i].word && l->proof[k].in == l->proof[i].in) break;
        if (!l->proof[i].word || k < LW_PROOFS) continue;
        check(start() == -19 && !on(), "an unknown kernel is declined");
    }
    code[l->proof[LW_PROOFS - 1].in][3 + LW_PROOFS - 1] = l->proof[LW_PROOFS - 1].word;
    no_list_fn = 1; check(start() == -19 && !on(), "a firmware without lists is declined"); no_list_fn = 0;
    check(start() == 0 && on() && lw == l, "the kernel is recognised");
    if (!on()) return;
    lw_copy = copy; lw_fdb_get = fdb_get;

    world(); silent("without a list nobody is reached");
    allow(ISO, 77); allow(ISO2, 77); silent("a list with another device changes nothing");
    allow(ISO, 1); silent("a listed wired device needs no copy");

    /* lists, but no names from the controller: the firmware's own answers to every frame, as without this rule */
    naming = 0; world(); allow(ISO, 2); allow(ISO, 5); allow(ISO, 4); allow(ISO2, 5); allow(ISO2, 6); allow(ISO, 6);
    lw_param_set("", 0); silent("lists without names change nothing"); same("nor what the firmware's checks answer");
    lw_param_set("wlan1=wlan2", 0); silent("nor do ports alone"); same("nor their answers");
    lw_param_set("020000000063", 0); silent("nor the name of a device that is not listed"); same("nor its answers");
    lw_param_set("", 0); naming = 1;

    world(); allow(ISO, 2);                                     /* the printer is on ISO's list */
    check(frame(ISO, 4, 3, DATA, 1) == 0, "a device off the list is not reached");
    check(frame(OPEN, 3, 4, DATA, 1) == 0, "nor does it reach the client");
    check(frame(ISO, 4, 5, DATA, 1) == 0 && frame(ISO, 4, 6, DATA, 1) == 0, "two isolated clients do not reach each other");
    check(frame(GUEST, 7, 2, DATA, 1) == 0 && frame(GUEST, 7, 8, DATA, 1) == 0, "a network without a list reaches nobody");
    check(frame(OPEN, 2, 7, DATA, 1) == 0 && frame(ISO2, 6, 2, DATA, 1) == 0, "another network's list does not count");
    check(frame(ISO, 4, 2, DATA, 20) == 0, "another VLAN is not reached");
    check(frame(OPEN, 2, 3, DATA, 1) == 0 && frame(ISO, 4, 1, DATA, 1) == 0 && frame(ETH, 1, 4, DATA, 1) == 0, "what the bridge delivers itself is not doubled");
    check(frame(ISO, 4, 9, DATA, 1) == 0 && frame(ISO, 4, 99, DATA, 1) == 0, "the AP itself and unknown devices get no copy");
    check(frame(ISO, 4, 0, MDNS, 1) == 0 && frame(ISO, 4, 0, RA, 1) == 0 && frame(OPEN, 2, 0, RA, 1) == 0, "other group frames are not copied");
    check(frame(OPEN, 3, 0, ARP, 1) == 0 && frame(GUEST, 7, 0, ARP, 1) == 0 && frame(GUEST, 7, 0, NS, 1) == 0, "ARP of an unlisted device is not copied");

    check(frame(ISO, 4, 2, DATA, 1) == 1 && went(0, OPEN, 2), "a client reaches its listed device");
    check(frame(OPEN, 2, 4, DATA, 1) == 1 && went(0, ISO, 4), "and the device answers");
    check(frame(ISO, 4, 0, ARP, 1) == 1 && went(0, OPEN, 2), "the client's ARP goes to the listed device only");
    check(frame(ISO, 4, 0, NS, 1) == 1 && went(0, OPEN, 2), "and its neighbour solicitation");
    check(frame(OPEN, 2, 0, ARP, 1) == 1 && went(0, ISO, 0), "the device's ARP goes to that network once");

    taken = 1; check(frame(ISO, 4, 2, DATA, 1) == 0, "a frame the firmware keeps is not copied"); taken = 0;
    frame(ISO, 4, 2, DATA, 1); check(next_calls > 0, "the firmware's own handler runs");
    port[OPEN][PORT_STATE] = 4; check(frame(ISO, 4, 2, DATA, 1) == 0, "a port that does not forward gets nothing"); port[OPEN][PORT_STATE] = 3;

    world(); allow(ISO, 5);                                     /* the device is on the isolated network itself */
    check(frame(ISO, 4, 5, DATA, 1) == 1 && went(0, ISO, 5) && frame(ISO, 5, 4, DATA, 1) == 1 && went(0, ISO, 4), "both on one isolated network");
    check(frame(ISO, 4, 0, ARP, 1) == 1 && went(0, ISO, 5), "ARP there goes to the listed device only");
    check(frame(ISO2, 6, 5, DATA, 1) == 0 && frame(ISO, 5, 6, DATA, 1) == 0, "the other network's own list decides");
    allow(ISO2, 5);
    check(frame(ISO2, 6, 5, DATA, 1) == 0 && frame(ISO, 5, 6, DATA, 1) == 0, "one of two isolated networks alone cannot allow it");
    check(frame(ISO, 5, 3, DATA, 1) == 0 && frame(OPEN, 3, 5, DATA, 1) == 0, "a listed device does not reach out to an unlisted one");
    check(frame(ISO, 5, 0, ARP, 1) == 1 && went(0, ISO, 0), "nor does its ARP");
    allow(ISO, 6);
    check(frame(ISO2, 6, 5, DATA, 1) == 1 && frame(ISO, 5, 6, DATA, 1) == 1 && frame(ISO2, 6, 4, DATA, 1) == 0, "with both lists the two reach each other");

    /* one network on two radios: ISO is wlan1, ISO2 is wlan2 */
    world(); allow(ISO, 5); allow(ISO2, 5);
    check(frame(ISO2, 6, 5, DATA, 1) == 0 && frame(ISO, 5, 6, DATA, 1) == 0, "two radios that are not named as one network stay two");
    check(lw_param_set("020000000005 wlan1=wlan3 wlan12=wlan2", 0) == 0 && frame(ISO2, 6, 5, DATA, 1) == 0, "nor does another pair join them");
    check(lw_param_set("020000000005 wlan1=wlan2\n", 0) == 0, "a pair of ports is taken");
    { char b[4096]; check(lw_param_get(b, 0) == 24 && !strcmp(b, "020000000005 wlan1=wlan2"), "and read back"); }
    check(frame(ISO2, 6, 5, DATA, 1) == 1 && went(0, ISO, 5) && frame(ISO, 5, 6, DATA, 1) == 1 && went(0, ISO2, 6), "the listed device is reached on the other radio");
    check(frame(ISO2, 6, 0, ARP, 1) == 1 && went(0, ISO, 5), "and by ARP");
    check(frame(ISO2, 6, 4, DATA, 1) == 0 && frame(ISO, 4, 6, DATA, 1) == 0, "two clients off the list do not reach each other there");
    check(frame(GUEST, 7, 5, DATA, 1) == 0 && frame(ISO, 5, 7, DATA, 1) == 0, "a third network stays apart");
    listed = 1; check(frame(ISO2, 6, 5, DATA, 1) == 0 && frame(ISO, 5, 6, DATA, 1) == 0, "both radios must list it");
    listed = 0; silent("a pair without a list opens nothing"); allow(ISO, 5); allow(ISO2, 5); naming = 0;
    { static const char *const wrong[] = { "wlan1=wlan2x", "wlan1=", "wlan1", "wlan1=wlan1", "wlan=wlan2", "wlan1=wlan999", "wlan1=eth0", "w", "020000000005 wlan1=wlan2 02" }; u32 i;
      for (i = 0; i < sizeof(wrong) / sizeof(wrong[0]); i++) {
          lw_param_set("020000000005 wlan1=wlan2", 0);
          check(lw_param_set(wrong[i], 0) == -22 && frame(ISO2, 6, 5, DATA, 1) == 0, wrong[i]);
      } }
    lw_param_set("020000000005 wlan1=wlan2", 0); check(lw_param_set("", 0) == 0 && frame(ISO2, 6, 5, DATA, 1) == 0, "an empty text parts them");

    /* a listed device on its own isolated network, against one that imitates the gateway */
    world(); allow(ISO, 1); allow(ISO, 5); allow(ISO, 10); allow(ISO2, 5);
    frame(ISO, 5, 1, DATA, 1); check(!let_in(0), "without the controller's names a listed device stays refused");
    frame(ISO, 5, 0, ARP, 1); check(!arp_goes(ETH), "and its ARP");
    check(lw_param_set("020000000005, 02000000000A 020000000004\n", 0) == 0, "the names are taken");
    { char b[4096]; check(lw_param_get(b, 0) == 38 && !strcmp(b, "020000000005 02000000000a 020000000004"), "and read back"); }
    frame(ISO, 5, 1, DATA, 1); check(let_in(0), "the device's frames are let in");
    frame(ISO, 10, 0, ARP, 1); check(let_in(0) && arp_goes(ETH), "also before the bridge knows it, and its ARP");
    frame(ISO, 10, 0, DATA, 1); check(let_in(68), "and its request for an address");
    frame(ISO, 5, 1, ARP, 1); check(arp_goes(ETH), "its answer to the gateway");
    frame(ISO, 5, 2, ARP, 1); check(!arp_goes(ETH), "not ARP to one address that is not listed");
    frame(ISO, 5, 0, ARP, 1); check(!arp_goes(OPEN) && !arp_goes(ISO2), "nor ARP to a client port: the rule above sends that");
    frame(ISO, 5, 1, DATA, 1); check(!br_ci_filter_hook(in.skb, port[ETH], 0, 0), "what the firmware refuses besides ARP stays refused");
    frame(ISO, 5, 1, DATA, 1); check(!let_in(67) && !let_in(53) && !let_in(1985), "a DHCP, DNS or HSRP server on the WLAN is not let in");
    frame(ISO, 1, 4, DATA, 1); check(!let_in(0), "a client with the gateway's address is not let in");
    frame(ISO, 1, 0, ARP, 1); check(!arp_goes(ETH), "nor its ARP");
    frame(ISO, 4, 1, DATA, 1); check(let_in(0), "an unlisted client is no imitation");
    frame(ISO2, 10, 0, DATA, 1); check(!lw_own(in.skb), "a name counts only where the network lists it");
    frame(ISO, 4, 0, ARP, 1); check(!lw_own(in.skb), "a name that is not listed changes nothing");
    frame(ETH, 5, 0, ARP, 1); check(!lw_own(in.skb), "nor does one on the wire");
    for (u32 bad = 0; bad < 4; bad++) {
        static const char *const text[] = { "02000000000", "020000000005x", "02:00:00:00:00:05", 0 };
        lw_param_set("020000000005", 0);
        check(lw_param_set(text[bad], 0) == -22, "a text that is no list is refused");
        frame(ISO, 5, 1, DATA, 1); check(!let_in(0), "and closes");
    }
    { static char many[65 * 12 + 1]; memset(many, '0', 65 * 12); check(lw_param_set(many, 0) == -22, "more than 64 are refused");
      many[64 * 12] = 0; check(lw_param_set(many, 0) == 0 && lw_devices[lw_devices_now].n == 64, "64 are not"); }
    lw_param_set("020000000005", 0); lw_param_set("", 0);
    frame(ISO, 5, 1, DATA, 1); check(!let_in(0), "an empty list closes");

    put(in.skb, l->data_len, 0, 1); naming = 1;
    module_exit_fn();
    check(aspoof_filter_hook == firmware_spoof && br_ci_filter_hook == firmware_filter && br_pif_inspection_hook == firmware_inspect, "unloading puts the firmware's checks back");
    check(!on() && rks_dnat_in_handler_hook == firmware_dnat, "unloading puts the firmware's handler back");
}

int main(void)
{
    u32 i, n = sizeof(lw_layouts) / sizeof(lw_layouts[0]);

    for (i = 0; i < n; i++) { l = &lw_layouts[i]; test_layout(); }
    printf("%s: %u layout(s), %d failure(s)\n", MODULE, (unsigned)n, failures);
    return failures != 0;
}
