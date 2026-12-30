/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * guest_page.h - lets a program on the AP answer a guest's redirected web request.
 *
 * On ZoneDirector 9.12.3 the driver sends every frame a guest network's access
 * list redirects to the controller: net80211_tac_xmit_to_ac_wlanid() has the
 * destination translated and calls the function afmod registered with
 * register_xmit_to_ac(). This part puts itself in front of that function.
 *
 * It acts only on an interface whose redirect address is 0, which the driver then
 * leaves untranslated. The firmware always sets one, so nothing changes until the
 * guest helper clears it. There, and only for frames of the redirect:
 *   an IPv4 TCP request to port 80   goes to the packet sockets of EtherType
 *                                    0x88b5 on lo: BSSID, guest, 0x88b5, IP packet
 *   anything else                    is dropped
 * Without such a socket the kernel frees the frame, and the guest stays shut out.
 * All other frames, the stations' management frames among them, go on to afmod.
 *
 * The imports are weak and the sk_buff offsets are used only after the driver's own
 * code shows them, as in mesh_gari.h.
 */
#ifndef GUEST_PAGE_H
#define GUEST_PAGE_H

#define GP_ETHERTYPE 0x88b5     /* IEEE 802: for local experiments */

extern void register_xmit_to_ac(void *fn) __attribute__((weak));
extern unsigned char *skb_pull(void *skb, unsigned int len) __attribute__((weak));
extern u16 eth_type_trans(void *skb, void *dev) __attribute__((weak));
extern int netif_rx(void *skb) __attribute__((weak));
extern void dev_kfree_skb_any(void *skb) __attribute__((weak));
extern void *dev_get_by_name(void *net, const char *name) __attribute__((weak));
extern char init_net[] __attribute__((weak));
extern void synchronize_net(void) __attribute__((weak));
struct gp_notifier { int (*call)(struct gp_notifier *, unsigned long, void *); void *next; int priority; };
extern int register_module_notifier(struct gp_notifier *nb) __attribute__((weak));
extern int unregister_module_notifier(struct gp_notifier *nb) __attribute__((weak));

/* 2.6.32.24 of 9.12.3 */
#define GP_DEV       0x18
#define GP_LEN       0x54
#define GP_DATA_LEN  0x58
#define GP_PROTOCOL  0x6a
#define GP_DATA      0xa0
#define GP_REDIRECT  0x2dc      /* net_device: the redirect's settings, its IPv4 address first */
#define GP_MODULE_NAME 0x0c     /* struct module */

/* Where the driver's own code uses each offset. The registers differ between the
 * builds for the two CPU generations, so only the operation and offset count. */
static const struct { const char *fn; u32 word, within; } gp_proof[] = {
    { "net80211_dnat_in_handler", 0x8c000000u | GP_DEV,      64 },   /* lw */
    { "net80211_dnat_in_handler", 0x8c000000u | GP_REDIRECT, 64 },
    { "ieee80211_deliver_data",   0x8c000000u | GP_DATA,     64 },
    { "ieee80211_deliver_data",   0xa4000000u | GP_PROTOCOL, 288 },  /* sh */
    { "tac_check_policy",         0x8c000000u | GP_LEN,      96 },
    { "tac_check_policy",         0x8c000000u | GP_DATA_LEN, 96 },
};

typedef int (*gp_exit_fn)(void *skb, u16 *info, u32 arg);

static gp_exit_fn *gp_slot;     /* the driver's pointer */
static gp_exit_fn gp_next;      /* what was in it */
static void *gp_lo;
static u8 gp_seen;

/* Takes a redirected frame of an interface whose redirect address is 0. Returns 1
 * when the frame is no longer the caller's. */
static int gp_frame(void *skb)
{
    const u32 *redirect, *dev = *(const u32 **)((u8 *)skb + GP_DEV);
    u8 *a = *(u8 **)((u8 *)skb + GP_DATA), *ip, guest[6], bssid[6];
    u32 len = *(u32 *)((u8 *)skb + GP_LEN), paged = *(u32 *)((u8 *)skb + GP_DATA_LEN);
    u32 hdr = 24, i;

    if (!dev)
        return 0;
    redirect = (const u32 *)dev[GP_REDIRECT / 4];
    if (!redirect || redirect[0])
        return 0;

    if (paged > len)
        goto drop;
    len -= paged;
    /* A data frame from a client, not of a bridge: addr1 BSSID, addr2 guest. */
    if (len < hdr || (a[0] & 0x0c) != 0x08 || (a[1] & 3) != 1)
        goto drop;
    if (a[0] & 0x80)
        hdr += 4;               /* QoS, padded to four bytes by the driver */
    if (len < hdr + 8 + 40)
        goto drop;
    ip = a + hdr + 8;
    if (ip[-8] != 0xaa || ip[-7] != 0xaa || ip[-6] != 3 || ip[-5] || ip[-4] || ip[-3] ||
        ip[-2] != 0x08 || ip[-1] != 0x00)
        goto drop;
    /* IPv4 without options, not a fragment, TCP to port 80 */
    if (ip[0] != 0x45 || (ip[6] & 0x3f) || ip[7] || ip[9] != 6 || ip[22] != 0 || ip[23] != 80)
        goto drop;

    for (i = 0; i < 6; i++) {
        bssid[i] = a[4 + i];
        guest[i] = a[10 + i];
    }
    a = skb_pull(skb, hdr + 8 - 14);
    if (!a)
        goto drop;
    for (i = 0; i < 6; i++) {
        a[i] = bssid[i];
        a[6 + i] = guest[i];
    }
    a[12] = GP_ETHERTYPE >> 8;
    a[13] = GP_ETHERTYPE & 0xff;
    *(u16 *)((u8 *)skb + GP_PROTOCOL) = eth_type_trans(skb, gp_lo);
    netif_rx(skb);
    if (!gp_seen) {
        gp_seen = 1;
        printk("guest-page: took the first web request\n");
    }
    return 1;
drop:
    dev_kfree_skb_any(skb);
    return 1;
}

/* info: the frame's network and radio; its sixth half-word is 1 for the stations'
 * management frames and 0 for the redirect's. */
static int gp_exit(void *skb, u16 *info, u32 arg)
{
    gp_exit_fn next = gp_next;

    if (!info[5] && gp_frame(skb))
        return 1;
    return next ? next(skb, info, arg) : 0;
}

/* After a module's start: afmod may have registered anew. Before its memory goes:
 * its function is not called again. */
static int gp_module_event(struct gp_notifier *nb, unsigned long state, void *mod)
{
    static const char afmod[] = "afmod";
    const char *name = (const char *)mod + GP_MODULE_NAME;
    u32 i;

    (void)nb;
    if (state == 0 && *gp_slot != gp_exit) {
        gp_next = *gp_slot;
        *gp_slot = gp_exit;
    }
    if (state == 2) {
        for (i = 0; i < sizeof(afmod); i++)
            if (name[i] != afmod[i])
                return 0;
        gp_next = 0;
        synchronize_net();
    }
    return 0;
}

static struct gp_notifier gp_modules = { .call = gp_module_event };

static int gp_shows(const char *f, u32 word, u32 n)
{
    const u32 *p = (const u32 *)kallsyms_lookup_name(f);
    u32 i;

    for (i = 0; p && i < n; i++)
        if ((p[i] & 0xfc00ffffu) == word)
            return 1;
    return 0;
}

/* The driver's pointer, from register_xmit_to_ac(): lui v0 / jr ra / sw a0,lo(v0). */
static gp_exit_fn *gp_find(void)
{
    const u32 *p = (const u32 *)register_xmit_to_ac;
    u32 i;

    for (i = 0; i < sizeof(gp_proof) / sizeof(gp_proof[0]); i++)
        if (!gp_shows(gp_proof[i].fn, gp_proof[i].word, gp_proof[i].within))
            return 0;
    if ((p[0] >> 16) != 0x3c02 || p[1] != 0x03e00008u || (p[2] >> 16) != 0xac44)
        return 0;
    return (gp_exit_fn *)((p[0] << 16) + (u32)(int)(short)(p[2] & 0xffff));
}

/* Returns 1 when in place, 0 when this firmware is not one it knows. */
static int gp_start(void)
{
    gp_exit_fn *slot;

    if (!register_xmit_to_ac || !skb_pull || !eth_type_trans || !netif_rx || !dev_kfree_skb_any ||
        !dev_get_by_name || !init_net || !synchronize_net || !register_module_notifier ||
        !unregister_module_notifier || !kallsyms_lookup_name)
        return 0;
    slot = gp_find();
    if (!slot || !*slot || (unsigned long)*slot != kallsyms_lookup_name("lwapp_xmit_to_ac"))
        return 0;
    gp_lo = dev_get_by_name(init_net, "lo");    /* lo never goes, so the reference may stay */
    if (!gp_lo)
        return 0;
    gp_next = *slot;
    gp_slot = slot;
    if (register_module_notifier(&gp_modules)) {
        gp_slot = 0;
        return 0;
    }
    *slot = gp_exit;
    printk("guest-page: ready\n");
    return 1;
}

static void gp_stop(void)
{
    if (!gp_slot)
        return;
    unregister_module_notifier(&gp_modules);
    if (*gp_slot == gp_exit)
        *gp_slot = gp_next;
    synchronize_net();          /* no CPU is still in gp_exit() */
}

#endif /* GUEST_PAGE_H */
