/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * mesh_gari.h - marks gateway ARP replies for wired mesh neighbours.
 *
 * A 5.x or later AP cabled to a mesh AP (an eMesh AP) ARP-pings the gateway to
 * learn whether the gateway is on its own wire.  The reply also reaches it
 * through its parent, so the parent has to mark it: rks_mesh_gari.ko, in 5.1
 * and later, replaces the Ethernet source of an ARP reply that came in over the
 * mesh uplink, for a wired mesh neighbour, with the parent's own mesh address.
 * 3.6 parents have no such module, and the AP behind them drops and re-takes
 * its uplink every 1-2 seconds.  This is the parent's half of that module.
 * See docs/mesh-gari.md.
 *
 * The work is split over the bridge's input and output:
 *   own beacons out      the AP's own mesh beacons (EtherType 0x88bc) carry its
 *                        mesh address, the one the neighbour compares with
 *   beacons in           those received on an Ethernet port name the wired
 *                        neighbours
 *   ARP replies through  from wlan63/wlan31 to such a neighbour are marked
 *
 * On 2.6.32 these are the bridge netfilter hooks LOCAL_OUT, PRE_ROUTING and
 * FORWARD.  The ARM kernels' bridge does not call those, so there the module
 * chains itself into two of the bridge's own hook pointers (MG_BRIDGE_HOOKS):
 *   br_l2uf_handler_hook        every frame in, before it is forwarded
 *   calea_mirror_downlink_hook  every frame out, forwarded or the AP's own
 * The output hook is not told where a frame came from, so the input hook notes
 * the reply and the output hook marks the one noted.
 *
 * The imports are weak: the 2.6 firmware has no netfilter, and the loader leaves
 * an unresolved weak symbol at 0.  There are no kernel headers either, so a set
 * of sk_buff offsets is used only after the kernel's own code shows it.
 *
 * The including file defines, before the include:
 *   mg_layouts[]     the sk_buff layouts of its kernels (struct mg_layout)
 *   MG_BRIDGE_HOOKS  to use the bridge's hook pointers in place of netfilter
 */
#ifndef MESH_GARI_H
#define MESH_GARI_H

extern volatile unsigned long jiffies;

static const struct mg_layout *mg_skb;
#define SKB_U32(skb, off) (*(u32 *)((u8 *)(skb) + (off)))

#define MESH_VERSION   3
#define MESH_ADDR      22       /* sender's mesh address, from the MAC header */
#define MG_SLOTS       16
#define MG_AGE         60000ul  /* jiffies: 1 minute at HZ 1000, 4 at 250 */

static struct {
    u8 mac[6];
    u8 used, wired;
    unsigned long seen;
#ifdef MG_BRIDGE_HOOKS
    u8 reply, from[6];          /* a reply from the mesh, and its Ethernet source */
    unsigned long reply_at;
    u8 score[2];                /* what was cleared in its last beacon */
#endif
} mg_nbr[MG_SLOTS];
static u8 mg_own[6];
static u8 mg_own_known, mg_marked;

static int mg_same(const u8 *a, const u8 *b)
{
    return !(((a[0] ^ b[0]) | (a[1] ^ b[1]) | (a[2] ^ b[2])) |
             ((a[3] ^ b[3]) | (a[4] ^ b[4]) | (a[5] ^ b[5])));
}

static void mg_copy(u8 *to, const u8 *from)
{
    to[0] = from[0]; to[1] = from[1]; to[2] = from[2];
    to[3] = from[3]; to[4] = from[4]; to[5] = from[5];
}

/* The MAC header, when at least `need` bytes from it are in the linear part. */
static u8 *mg_frame(void *skb, u32 need)
{
    u8 *data = (u8 *)SKB_U32(skb, mg_skb->data);
    u32 len = SKB_U32(skb, mg_skb->len), paged = SKB_U32(skb, mg_skb->data_len);
    u8 *mac;

    if (mg_skb->head)
        mac = (u8 *)SKB_U32(skb, mg_skb->head) +
              *(u16 *)((u8 *)skb + mg_skb->mac_header);
    else
        mac = (u8 *)SKB_U32(skb, mg_skb->mac_header);

    if (!mac || mac > data || (u32)(data - mac) > 18 || paged > len)
        return 0;
    return mac + need <= data + (len - paged) ? mac : 0;
}

/* The sender's mesh address when skb is a mesh beacon, else 0. */
static u8 *mg_beacon(void *skb)
{
    const u8 *protocol = (u8 *)skb + mg_skb->protocol;
    u8 *m;

    if (protocol[0] != 0x88 || protocol[1] != 0xbc)
        return 0;
    m = mg_frame(skb, MESH_ADDR + 6);
    if (!m || m[14] != MESH_VERSION || (m[MESH_ADDR] & 1))
        return 0;
    return m + MESH_ADDR;
}

#include "mesh_yield.h"

/* addr as mg_beacon() gives it, in a beacon this AP sends. */
static void mg_set_own(void *skb, const u8 *addr)
{
    const u8 *m = mg_frame(skb, MY_STATE + 1);

    if (m)
        my_own_beacon(m);
    if (!(mg_own_known && mg_same(mg_own, addr))) {
        mg_copy(mg_own, addr);
        mg_own_known = 1;
    }
}

/* struct net_device starts with the interface name. */
static int mg_is_wire(const char *n)
{
    return n[0] == 'e' && n[1] == 't' && n[2] == 'h';
}

static int mg_is_uplink(const char *n)
{
    return n[0] == 'w' && n[1] == 'l' && n[2] == 'a' && n[3] == 'n' &&
           ((n[4] == '6' && n[5] == '3') || (n[4] == '3' && n[5] == '1')) &&
           !n[6];
}

/* The kernel's skb_make_writable(), looked up by name: not every kernel need export it. */
static int (*mg_make_writable)(void *skb, unsigned int len);

/* The MAC header of a beacon as mg_frame(), in bytes only this skb has; else 0. */
static u8 *mg_private(void *skb)
{
    u8 *m = mg_frame(skb, MY_NEED);

    if (!m || !mg_make_writable ||
        !mg_make_writable(skb, MY_NEED - ((u8 *)SKB_U32(skb, mg_skb->data) - m)))
        return 0;
    return mg_frame(skb, MY_NEED);
}

/* A wired neighbour's beacon whose score is to be cleared, else 0. */
static u8 *mg_to_clear(void *skb)
{
    u8 *m = mg_own_known ? mg_frame(skb, MY_NEED) : 0;

    return m && !mg_same(mg_own, m + MESH_ADDR) && my_keeps(m, mg_own) ? m : 0;
}

/* Lists the sender of a beacon that came in. */
static void mg_heard(const u8 *addr, u8 wired)
{
    unsigned long now = jiffies, age, oldest = 0;
    u32 i, slot = 0;

    if (mg_own_known && mg_same(mg_own, addr))
        return;
    for (i = 0; i < MG_SLOTS; i++) {
        if (mg_nbr[i].used && mg_same(mg_nbr[i].mac, addr)) {
            if (wired || !mg_nbr[i].wired || now - mg_nbr[i].seen > MG_AGE) {
                mg_nbr[i].wired = wired;
                mg_nbr[i].seen = now;
            }
            return;
        }
        age = mg_nbr[i].used ? now - mg_nbr[i].seen : ~0ul;
        if (age > oldest) {
            oldest = age;
            slot = i;
        }
    }
    mg_nbr[slot].used = 0;
    mg_copy(mg_nbr[slot].mac, addr);
    mg_nbr[slot].wired = wired;
    mg_nbr[slot].seen = now;
#ifdef MG_BRIDGE_HOOKS
    mg_nbr[slot].reply = 0;
#endif
    mg_nbr[slot].used = 1;
}

/* The MAC header of an ARP reply to a wired neighbour, and its slot; else 0. */
static u8 *mg_reply(void *skb, u32 *slot)
{
    u8 *m = mg_frame(skb, 14), *a;
    u32 i, l2 = 14;

    if (!m)
        return 0;
    if (m[12] == 0x81 && m[13] == 0x00) {
        l2 = 18;
        if (!mg_frame(skb, l2))
            return 0;
    }
    if (m[l2 - 2] != 0x08 || m[l2 - 1] != 0x06 || !mg_frame(skb, l2 + 28))
        return 0;
    a = m + l2;
    /* Ethernet, IPv4, reply */
    if (a[0] || a[1] != 1 || a[2] != 8 || a[3] || a[4] != 6 || a[5] != 4 ||
        a[6] || a[7] != 2)
        return 0;
    for (i = 0; i < MG_SLOTS; i++)
        if (mg_nbr[i].used && mg_nbr[i].wired &&
            jiffies - mg_nbr[i].seen <= MG_AGE && mg_same(mg_nbr[i].mac, a + 18)) {
            *slot = i;
            return m;
        }
    return 0;
}

static void mg_mark(u8 *m)
{
    mg_copy(m + 6, mg_own);
    if (!mg_marked) {
        mg_marked = 1;
        printk("mesh-gari: marked the first ARP reply\n");
    }
}

#ifdef MG_BRIDGE_HOOKS

extern void (*br_l2uf_handler_hook)(void *skb) __attribute__((weak));
extern int (*calea_mirror_downlink_hook)(int arg, void *skb) __attribute__((weak));
extern void synchronize_net(void) __attribute__((weak));

#define MG_HOLD 50ul            /* jiffies from the bridge's input to its output */

static void (*mg_next_input)(void *skb);
static int (*mg_next_output)(int arg, void *skb);

static u32 mg_slot(const u8 *addr)
{
    u32 i;

    for (i = 0; i < MG_SLOTS; i++)
        if (mg_nbr[i].used && mg_same(mg_nbr[i].mac, addr))
            break;
    return i;
}

static void mg_input(void *skb)
{
    const char *dev = (const char *)SKB_U32(skb, mg_skb->dev);
    const u8 *addr = mg_beacon(skb);
    u8 *m;
    u32 i;

    if (dev && addr) {
        mg_heard(addr, mg_is_wire(dev));
        if ((i = mg_slot(addr)) < MG_SLOTS)
            mg_nbr[i].score[0] = mg_nbr[i].score[1] = 0;
        /* The bridge copies it after this; mg_output() puts the score back. */
        if (mg_is_wire(dev) && i < MG_SLOTS && (m = mg_to_clear(skb)) != 0) {
            mg_nbr[i].score[0] = m[MY_SCORE];
            mg_nbr[i].score[1] = m[MY_SCORE + 1];
            my_clear(m);
        }
    } else if (dev && mg_own_known && (m = mg_reply(skb, &i)) != 0) {
        mg_nbr[i].reply = 0;
        if (mg_is_uplink(dev)) {
            mg_copy(mg_nbr[i].from, m + 6);
            mg_nbr[i].reply_at = jiffies;
            mg_nbr[i].reply = 1;
        }
    }
    if (mg_next_input)
        mg_next_input(skb);
}

static int mg_output(int arg, void *skb)
{
    const char *dev = (const char *)SKB_U32(skb, mg_skb->dev);
    const u8 *addr = mg_beacon(skb);
    u8 *m;
    u32 i;

    if (dev && mg_is_wire(dev)) {
        if (addr) {
            /* a forwarded beacon was heard on its way in */
            if ((i = mg_slot(addr)) == MG_SLOTS)
                mg_set_own(skb, addr);
            else if ((mg_nbr[i].score[0] | mg_nbr[i].score[1]) && (m = mg_private(skb)) != 0) {
                m[MY_SCORE] = mg_nbr[i].score[0];
                m[MY_SCORE + 1] = mg_nbr[i].score[1];
            }
        } else if (mg_own_known && (m = mg_reply(skb, &i)) != 0 &&
                   mg_nbr[i].reply && jiffies - mg_nbr[i].reply_at <= MG_HOLD &&
                   mg_same(mg_nbr[i].from, m + 6))
            mg_mark(m);
    }
    return mg_next_output ? mg_next_output(arg, skb) : 0;
}

static int mg_can_hook(void)
{
    return &br_l2uf_handler_hook && &calea_mirror_downlink_hook && synchronize_net;
}

static int mg_hook(void)
{
    mg_next_input = br_l2uf_handler_hook;
    mg_next_output = calea_mirror_downlink_hook;
    br_l2uf_handler_hook = mg_input;
    calea_mirror_downlink_hook = mg_output;
    return 0;
}

static void mg_unhook(void)
{
    calea_mirror_downlink_hook = mg_next_output;
    br_l2uf_handler_hook = mg_next_input;
    synchronize_net();          /* no CPU is still in either hook */
}

#else /* bridge netfilter */

#define MG_ARGS const void *num, void *skb, const char *in, const char *out, \
                int (*okfn)(void *)

struct nf_hook_ops {
    void *next, *prev;
    unsigned int (*hook)(MG_ARGS);
    void *owner;
    u8 pf;
    unsigned int hooknum;
    int priority;
};

extern int nf_register_hooks(struct nf_hook_ops *reg, unsigned int n) __attribute__((weak));
extern void nf_unregister_hooks(struct nf_hook_ops *reg, unsigned int n) __attribute__((weak));

#define NF_ACCEPT        1
#define PF_BRIDGE        7
#define BR_PRE_ROUTING   0
#define BR_LOCAL_IN      1
#define BR_FORWARD       2
#define BR_LOCAL_OUT     3

static unsigned int mg_local_out(MG_ARGS)
{
    const u8 *addr = mg_beacon(skb);

    if (addr)
        mg_set_own(skb, addr);
    return NF_ACCEPT;
}

static unsigned int mg_pre_routing(MG_ARGS)
{
    const u8 *addr = mg_beacon(skb);

    if (addr && in && mg_is_wire(in))
        mg_heard(addr, 1);
    return NF_ACCEPT;
}

/* What the bridge gives this AP itself. */
static unsigned int mg_local_in(MG_ARGS)
{
    u8 *m;

    if (in && mg_is_wire(in) && mg_beacon(skb) && mg_to_clear(skb) && (m = mg_private(skb)) != 0)
        my_clear(m);
    return NF_ACCEPT;
}

static unsigned int mg_forward(MG_ARGS)
{
    u8 *m;
    u32 i;

    if (mg_own_known && in && mg_is_uplink(in) && (m = mg_reply(skb, &i)) != 0)
        mg_mark(m);
    return NF_ACCEPT;
}

static struct nf_hook_ops mg_hooks[] = {
    { .hook = mg_local_out,   .pf = PF_BRIDGE, .hooknum = BR_LOCAL_OUT },
    { .hook = mg_pre_routing, .pf = PF_BRIDGE, .hooknum = BR_PRE_ROUTING },
    { .hook = mg_local_in,    .pf = PF_BRIDGE, .hooknum = BR_LOCAL_IN },
    { .hook = mg_forward,     .pf = PF_BRIDGE, .hooknum = BR_FORWARD },
};
#define MG_HOOKS (sizeof(mg_hooks) / sizeof(mg_hooks[0]))

static int mg_can_hook(void)
{
    return nf_register_hooks && nf_unregister_hooks;
}

static int mg_hook(void)
{
    return nf_register_hooks(mg_hooks, MG_HOOKS);
}

static void mg_unhook(void)
{
    nf_unregister_hooks(mg_hooks, MG_HOOKS);
}

#endif /* MG_BRIDGE_HOOKS */

/* Whether instruction word w is among the first n words of kernel function f. */
static int mg_has_word(const char *f, u32 w, u32 n)
{
    const u32 *p = (const u32 *)kallsyms_lookup_name(f);
    u32 i;

    for (i = 0; p && i < n; i++)
        if (p[i] == w)
            return 1;
    return 0;
}

static const char *const mg_proof_in[] = {
    "skb_make_writable", "br_handle_frame", "br_dev_queue_push_xmit"
};

/* The layout whose every instruction the kernel's own code shows, else 0. */
static const struct mg_layout *mg_find_layout(void)
{
    u32 i, k;

    for (i = 0; i < sizeof(mg_layouts) / sizeof(mg_layouts[0]); i++) {
        const struct mg_layout *l = &mg_layouts[i];

        for (k = 0; k < MG_PROOFS; k++)
            if (l->proof[k].word &&
                !mg_has_word(mg_proof_in[l->proof[k].in], l->proof[k].word, 64))
                break;
        if (k == MG_PROOFS)
            return l;
    }
    return 0;
}

/* Returns 1 when the hooks are in place, 0 when this firmware needs none. */
static int mg_start(void)
{
    if (!kallsyms_lookup_name || !mg_can_hook())
        return 0;
    if (kallsyms_lookup_name("rks_mesh_gari_handler")) {
        printk("mesh-gari: already in this firmware\n");
        return 0;
    }
    mg_skb = mg_find_layout();
    if (!mg_skb)
        return 0;
    mg_make_writable = (int (*)(void *, unsigned int))kallsyms_lookup_name("skb_make_writable");
    if (mg_hook()) {
        mg_skb = 0;
        return 0;
    }
    printk("mesh-gari: active\n");
    return 1;
}

static void mg_stop(void)
{
    if (mg_skb)
        mg_unhook();
}

#endif /* MESH_GARI_H */
