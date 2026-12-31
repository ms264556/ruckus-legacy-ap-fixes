/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * rmc_dpi_mod.c - sees the names clients ask for, on APs whose firmware has no traffic engine and no packet filter
 * (ZoneDirector 9.12.3 and SmartZone 2.6 on MIPS, Linux 2.6.32.24).
 *
 * The kernel gives every frame that comes in by a port of a bridge to br_handle_frame_hook. This module puts itself in
 * front of it. For the networks the program rmc-dpi names it
 *   holds a DNS question, TLS ClientHello or HTTP request until the program has said whether it may go on,
 *   tells the program those and the DNS answers,
 *   counts bytes by client and server, and marks the packets of the flows the program gives a class,
 *   drops what only a router or a DHCP server sends, when it comes from a client.
 * All decisions are the program's. Without one that listens nothing is held: a frame waits DPI_HOLD_MS at most, and after
 * DPI_DEAF frames without an answer none does until the program reads or writes again. After DPI_GONE without a word from the
 * program, which reads the flows every 2 s, every frame goes on untouched.
 *
 * One CPU, no preemption: local_bh_disable() is all the locking there is. No kernel headers either, so each offset is
 * used only after the kernel's own code shows it (dpi_proof).
 */
#include "rmc-dpi.h"

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

extern volatile unsigned long jiffies;
extern int printk(const char *fmt, ...);
extern unsigned long kallsyms_lookup_name(const char *name);
extern void local_bh_disable(void);
extern void local_bh_enable(void);
extern void synchronize_net(void);
extern void *dev_alloc_skb(unsigned int len);
extern unsigned char *skb_put(void *skb, unsigned int len);
extern u16 eth_type_trans(void *skb, void *dev);
extern int netif_rx(void *skb);
extern void kfree_skb(void *skb);
extern int skb_copy_bits(const void *skb, int offset, void *to, int len);
extern int pskb_expand_head(void *skb, int head, int tail, unsigned int gfp);
extern void *dev_get_by_name(void *net, const char *name);
extern char init_net[];
extern void *create_proc_entry(const char *name, u16 mode, void *parent);
extern void remove_proc_entry(const char *name, void *parent);

typedef void *(*frame_fn)(void *port, void *skb);
extern frame_fn br_handle_frame_hook;

#define GFP_ATOMIC   0x20
#define HZ           1000

/* struct sk_buff */
#define SKB_DEV      0x18
#define SKB_LEN      0x54
#define SKB_DATA_LEN 0x58
#define SKB_PROTOCOL 0x6a
#define SKB_MAC      0x90
#define SKB_DATA     0xa0
#define SKB_USERS    0xa8
/* struct net_device, struct proc_dir_entry */
#define DEV_REFCNT   0x1dc
#define PDE_READ     0x40
#define PDE_WRITE    0x44

#define AT(p, off, type) (*(type *)((u8 *)(p) + (off)))

/* Where the kernel uses each offset: operation, base register left out, within so many words of the function. */
static const struct { const char *fn; u32 word, within; } dpi_proof[] = {
    { "br_handle_frame",        0x8c000000u | SKB_MAC,      8 },     /* lw */
    { "br_handle_frame",        0x8c000000u | SKB_USERS,    48 },
    { "br_handle_frame_finish", 0x8c000000u | SKB_DEV,      16 },
    { "netif_receive_skb",      0x8c000000u | SKB_DATA,     160 },
    { "netif_receive_skb",      0x94000000u | SKB_PROTOCOL, 224 },   /* lhu */
    { "skb_copy_bits",          0x8c000000u | SKB_LEN,      32 },
    { "skb_copy_bits",          0x8c000000u | SKB_DATA_LEN, 32 },
    { "dev_get_by_name",        0x24000000u | DEV_REFCNT,   10 },    /* addiu */
    { "proc_file_read",         0x8c000000u | PDE_READ,     96 },
    { "proc_file_write",        0x8c000000u | PDE_WRITE,    16 },
};

#define DPI_HELD     32
#define HELLOS       32
#define HELLO_WAIT   (10u * HZ)
#define DPI_DEAF     8
#define DPI_GONE     (10u * HZ)
#define FLOWS        1024                /* a power of 2 */
#define PROBES       8
#define FLOW_IDLE    (120u * HZ)

static struct held {
    void *skb;
    u32 id;
    unsigned long since;
    u8 freed;                            /* let go: the next time it comes by it is not asked about */
    char dev[16];
} held[DPI_HELD];

static struct flow {
    struct dpi_flow f;
    unsigned long seen;                  /* 0: free */
} flows[FLOWS];                          /* not from kmalloc: 40 kB in one piece may not be there after weeks */

/* TLS ClientHellos whose record goes on in the next segments, which are asked about too. */
static struct hello {
    struct dpi_key k;
    u8 sport[2];
    u32 next, left;                      /* the sequence number after the first segment, and what is to come */
} hellos[HELLOS];
static u32 hello_at;
static unsigned long hello_seen;         /* the last one */

static u8 nets[DPI_WLANS];
static u8 any, waiting, unanswered;      /* the networks' flags together; the slots of held[] in use; questions in a row without an answer */
static unsigned long heard;              /* when the program last read or wrote */
static u32 next_id = 1;
static frame_fn next_hook;
static void *lo;

static void copy(void *to, const void *from, u32 n)
{
    u8 *t = to;
    const u8 *f = from;

    while (n--)
        *t++ = *f++;
}

static int differ(const void *a, const void *b, u32 n)
{
    const u8 *x = a, *y = b;

    while (n--)
        if (*x++ != *y++)
            return 1;
    return 0;
}

static void put_dev(void *dev)
{
#ifdef DPI_TEST
    AT(dev, DEV_REFCNT, int)--;
#else
    int t, *count = &AT(dev, DEV_REFCNT, int);

    __asm__ __volatile__("1: ll %0, %1\n\taddiu %0, %0, -1\n\tsc %0, %1\n\tbeqz %0, 1b\n\tnop" : "=&r" (t), "+m" (*count));
#endif
}

/* Copies n bytes a program gave; the bytes left over are returned. The kernel's own routine, which survives a bad address. */
static u32 from_user(void *to, const void *from, u32 n)
{
#ifdef DPI_TEST
    copy(to, from, n);
    return 0;
#else
    extern char __copy_user[];
    register void *a0 __asm__("$4") = to;
    register const void *a1 __asm__("$5") = from;
    register u32 a2 __asm__("$6") = n;

    if ((u32)from >= 0x80000000u || (u32)from + n >= 0x80000000u)
        return n;
    __asm__ __volatile__(".set push\n\t.set noreorder\n\t.set noat\n\tla $1, __copy_user\n\tjalr $1\n\taddu $1, %1, %2\n\t.set pop"
                         : "+r" (a0), "+r" (a1), "+r" (a2) : "i" (__copy_user)
                         : "$2", "$3", "$8", "$9", "$10", "$11", "$12", "$13", "$14", "$15", "$24", "$25", "$31", "memory");
    return a2;
#endif
}

/* The number of wlanN, -1 for another interface. struct net_device starts with the name. */
static int wlan_of(const char *n)
{
    int v;

    if (n[0] != 'w' || n[1] != 'l' || n[2] != 'a' || n[3] != 'n' || n[4] < '0' || n[4] > '9')
        return -1;
    for (v = 0, n += 4; *n >= '0' && *n <= '9' && v < DPI_WLANS; n++)
        v = v * 10 + *n - '0';
    return *n || v >= DPI_WLANS ? -1 : v;
}

/* ---- frames held for an answer ---- */

/* Lets a held frame go on: it comes in anew, as if from its interface, if that is still there. */
static void let_go(struct held *h)
{
    void *dev = dev_get_by_name(init_net, h->dev);

    if (dev && dev == AT(h->skb, SKB_DEV, void *)) {
        h->freed = 1;
        h->since = jiffies;
        if (netif_rx(h->skb)) {          /* dropped, the queue is full */
            h->skb = 0;
            waiting--;
        }
    } else {
        kfree_skb(h->skb);
        h->skb = 0;
        waiting--;
    }
    if (dev)
        put_dev(dev);
}

static void let_old_go(void)
{
    u32 i;

    for (i = 0; i < DPI_HELD; i++) {
        struct held *h = &held[i];

        if (!h->skb || jiffies - h->since < DPI_HOLD_MS * HZ / 1000)
            continue;
        if (h->freed) {                  /* lost on its way back */
            h->skb = 0;
            waiting--;
            continue;
        }
        if (unanswered < 255)
            unanswered++;
        let_go(h);
    }
}

/* Whether skb is one that was let go. */
static int was_held(void *skb)
{
    u32 i;

    for (i = 0; i < DPI_HELD; i++)
        if (held[i].skb == skb && held[i].freed) {
            held[i].skb = 0;
            waiting--;
            return 1;
        }
    return 0;
}

/* ---- what the program hears ---- */

/* Gives the program a copy of the frame. The first byte of IP is at data. Returns 0 when it could not. */
static int say(void *skb, u8 kind, u8 dir, u8 wlan, u32 id)
{
    u8 *data = AT(skb, SKB_DATA, u8 *), *mac = AT(skb, SKB_MAC, u8 *), *p;
    u32 len = AT(skb, SKB_LEN, u32), l2 = data - mac, i;
    struct dpi_msg *m;
    void *s;

    if (l2 != 14 || len > 1600)
        return 0;
    s = dev_alloc_skb(14 + sizeof(*m) + l2 + len + 2);
    if (!s)
        return 0;
    p = skb_put(s, 14 + sizeof(*m) + l2 + len);
    for (i = 0; i < 12; i++)
        p[i] = 0;
    p[12] = DPI_ETHERTYPE >> 8;
    p[13] = DPI_ETHERTYPE & 0xff;
    p += 14;
    p[0] = kind;
    p[1] = dir;
    p[2] = wlan;
    p[3] = mac[12] == 0x81 && !mac[13] ? 18 : 14;
    copy(p + 4, &id, 4);
    p += sizeof(*m);
    copy(p, mac, l2);
    if (skb_copy_bits(skb, 0, p + l2, len)) {
        kfree_skb(s);
        return 0;
    }
    AT(s, SKB_PROTOCOL, u16) = eth_type_trans(s, lo);
    netif_rx(s);
    return 1;
}

/* Holds the frame and asks; 0 when it goes on without. */
static int ask(void *skb, u8 wlan)
{
    void *dev = AT(skb, SKB_DEV, void *);
    u32 i;

    if (unanswered >= DPI_DEAF)
        return 0;
    for (i = 0; i < DPI_HELD; i++) {
        struct held *h = &held[i];

        if (h->skb)
            continue;
        /* A frame someone else holds too cannot be put in a queue. */
        if (AT(skb, SKB_USERS, int) != 1)
            return 0;
        if (!say(skb, DPI_ASK, DPI_UP, wlan, next_id))
            return 0;
        h->id = next_id++;
        h->since = jiffies;
        h->freed = 0;
        copy(h->dev, dev, sizeof(h->dev));
        h->skb = skb;
        waiting++;
        return 1;
    }
    return 0;
}

/* ---- packets ---- */

struct packet {
    struct dpi_key k;
    u8 *ip;                              /* the IP header */
    u8 v6;
    u32 l4, size;                        /* its length; the IP packet's length */
    u8 sport[2], dport[2];
    u8 *payload;                         /* TCP or UDP payload, and how much of it can be read here */
    u32 room;
};

/* Reads the headers of a TCP or UDP packet; 0 for anything else. */
static int read_packet(void *skb, struct packet *p)
{
    u8 *d = AT(skb, SKB_DATA, u8 *), *t = (u8 *)skb + SKB_PROTOCOL;
    u32 len = AT(skb, SKB_LEN, u32), paged = AT(skb, SKB_DATA_LEN, u32), h;

    if (paged > len)
        return 0;
    len -= paged;
    if (t[0] == 0x81 && !t[1]) {
        if (len < 4)
            return 0;
        t = d + 2;
        d += 4;
        len -= 4;
    }
    p->ip = d;
    if (t[0] == 0x08 && !t[1]) {
        if (len < 28 || (d[0] >> 4) != 4)
            return 0;
        p->v6 = 0;
        p->l4 = (d[0] & 15) * 4;
        p->k.proto = d[9];
        p->size = d[2] << 8 | d[3];
        if (p->l4 < 20 || (d[6] & 0x1f) || d[7])
            return 0;                    /* a later fragment has no ports */
    } else if (t[0] == 0x86 && t[1] == 0xdd) {
        if (len < 48 || (d[0] >> 4) != 6)
            return 0;
        p->v6 = 1;
        p->l4 = 40;
        p->k.proto = d[6];
        p->size = 40 + (d[4] << 8 | d[5]);
    } else {
        return 0;
    }
    if (p->k.proto == 6)
        h = p->l4 + 20;
    else if (p->k.proto == 17)
        h = p->l4 + 8;
    else
        return 0;
    if (len < h)
        return 0;
    d += p->l4;
    copy(p->sport, d, 2);
    copy(p->dport, d + 2, 2);
    if (p->k.proto == 6)
        h = p->l4 + (d[12] >> 4) * 4;
    p->payload = p->ip + h;
    p->room = len > h ? len - h : 0;
    if (p->size < h + p->room)
        p->room = p->size > h ? p->size - h : 0;    /* padding of a short frame */
    return 1;
}

/* The key's client and server: from is 1 when the packet is the client's. */
static void name_ends(struct packet *p, const u8 *mac, int from)
{
    static const u8 mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

    copy(p->k.mac, mac + (from ? 6 : 0), 6);
    if (p->v6) {
        copy(p->k.ip, p->ip + (from ? 24 : 8), 16);
    } else {
        copy(p->k.ip, mapped, 12);
        copy(p->k.ip + 12, p->ip + (from ? 16 : 12), 4);
    }
    copy(p->k.port, from ? p->dport : p->sport, 2);
}

static int port_is(const u8 *p, u32 n) { return (u32)(p[0] << 8 | p[1]) == n; }

static u32 seq_of(const struct packet *p)
{
    const u8 *t = p->ip + p->l4;

    return (u32)t[4] << 24 | t[5] << 16 | t[6] << 8 | t[7];
}

/* The hello of this connection, or 0. */
static struct hello *hello_of(const struct packet *p)
{
    u32 i;

    for (i = 0; i < HELLOS; i++) {
        struct hello *h = &hellos[i];

        if (h->left && !differ(h->sport, p->sport, 2) && !differ(h->k.ip, p->k.ip, 18) && !differ(h->k.mac, p->k.mac, 6))
            return h;
    }
    return 0;
}

/* A TLS ClientHello or the rest of one, or the start of an HTTP request. */
static int names_host(const struct packet *p)
{
    const u8 *b = p->payload;
    struct hello *h;
    u32 size;

    if (p->k.proto != 6 || !p->room)
        return 0;
    if (p->room >= 16 && b[0] == 0x16 && b[1] == 3 && b[5] == 1) {
        size = 5 + (b[3] << 8 | b[4]);
        h = hello_of(p);
        if (size > p->room) {
            if (!h)
                h = &hellos[hello_at++ % HELLOS];
            h->k = p->k;
            copy(h->sport, p->sport, 2);
            h->next = seq_of(p) + p->room;
            h->left = size - p->room;
            hello_seen = jiffies;
        } else if (h) {
            h->left = 0;
        }
        return 1;
    }
    if (hello_seen && jiffies - hello_seen < HELLO_WAIT && (h = hello_of(p)) && seq_of(p) - h->next < h->left)
        return 1;
    if (p->room < 16)
        return 0;
    return port_is(p->dport, 80) &&
           ((b[0] == 'G' && b[1] == 'E' && b[2] == 'T' && b[3] == ' ') || (b[0] == 'P' && b[1] == 'O' && b[2] == 'S' && b[3] == 'T') ||
            (b[0] == 'H' && b[1] == 'E' && b[2] == 'A' && b[3] == 'D'));
}

/* A router advertisement, or a DHCP or DHCPv6 answer. */
static int serves(void *skb)
{
    u8 *d = AT(skb, SKB_DATA, u8 *), *t = (u8 *)skb + SKB_PROTOCOL;
    u32 len = AT(skb, SKB_LEN, u32), paged = AT(skb, SKB_DATA_LEN, u32), at, i;
    u8 next;

    if (paged > len)
        return 0;
    len -= paged;
    if (t[0] == 0x81 && !t[1]) {
        if (len < 4)
            return 0;
        t = d + 2;
        d += 4;
        len -= 4;
    }
    if (t[0] == 0x08 && !t[1]) {
        at = (d[0] & 15) * 4;
        return len >= 20 && at >= 20 && len >= at + 4 && d[9] == 17 && !(d[6] & 0x1f) && !d[7] && port_is(d + at + 2, 68);
    }
    if (t[0] != 0x86 || t[1] != 0xdd || len < 44)
        return 0;
    next = d[6];
    at = 40;
    for (i = 0; i < 4 && (next == 0 || next == 43 || next == 60) && len >= at + 8; i++) {   /* extension headers */
        next = d[at];
        at += 8 + d[at + 1] * 8;
    }
    if (len < at + 4)
        return 0;
    return (next == 58 && d[at] == 134) || (next == 17 && port_is(d + at + 2, 546));
}

/* ---- flows ---- */

static struct flow *flow_of(const struct dpi_key *k, int make)
{
    const u8 *b = (const u8 *)k;
    u32 h = k->proto, i;
    struct flow *f, *old = 0;

    for (i = 2; i < 6; i++)
        h = h * 31 + b[i];
    for (i = 12; i < 16; i++)
        h = h * 31 + k->ip[i];
    h = h * 31 + k->port[0];
    h = h * 31 + k->port[1];
    h ^= h >> 10;
    for (i = 0; i < PROBES; i++) {
        f = &flows[(h + i) & (FLOWS - 1)];
        if (f->seen) {
            if (f->f.key.proto == k->proto && !differ(f->f.key.ip, k->ip, 18) && !differ(f->f.key.mac, k->mac, 6))
                return f;
            if (jiffies - f->seen > FLOW_IDLE && !f->f.up && !f->f.down)
                f->seen = 0;
        }
        if (!old || (old->seen && (!f->seen || jiffies - f->seen > jiffies - old->seen)))
            old = f;
    }
    if (!make)
        return 0;
    old->f.key = *k;
    old->f.key.tos = 0;
    old->f.up = old->f.down = 0;
    return old;
}

/* Sets the DSCP bits of the packet to tos. Its bytes may be in another place afterwards. */
static void mark(void *skb, struct packet *p, u8 tos)
{
    u8 *ip = p->ip, was;
    u32 at = ip - AT(skb, SKB_DATA, u8 *), sum;

    was = p->v6 ? (u8)(ip[0] << 4 | ip[1] >> 4) : ip[1];
    tos = (tos & 0xfc) | (was & 3);
    if (was == tos)
        return;
    /* Bytes a tap also holds are not changed under it: the copy is this frame's alone. */
    if (AT(skb, SKB_USERS, int) != 1 || pskb_expand_head(skb, 0, 0, GFP_ATOMIC))
        return;
    ip = AT(skb, SKB_DATA, u8 *) + at;
    p->payload += ip - p->ip;
    p->ip = ip;
    if (p->v6) {
        ip[0] = 0x60 | tos >> 4;
        ip[1] = (u8)(tos << 4) | (ip[1] & 15);
        return;
    }
    ip[1] = tos;
    sum = (ip[10] << 8 | ip[11]) + was + (0xffff - tos);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    ip[10] = sum >> 8;
    ip[11] = sum;
}

static void count(void *skb, struct packet *p, int wlan, int up)
{
    struct flow *f = flow_of(&p->k, up);

    if (!f)
        return;
    f->seen = jiffies ? jiffies : 1;
    if (up) {
        f->f.key.wlan = wlan;
        f->f.up += p->size;
    } else {
        f->f.down += p->size;
    }
    if (f->f.key.tos)
        mark(skb, p, f->f.key.tos);
}

/* ---- the hook ---- */

static void *frame(void *port, void *skb)
{
    const char *dev = AT(skb, SKB_DEV, const char *);
    const u8 *mac;
    struct packet p;
    int wlan;
    u8 net;

    if (!any)
        goto on;
    if (waiting) {
        if (was_held(skb))
            goto on;
        let_old_go();
    }
    if (jiffies - heard > DPI_GONE) {
        any = 0;                         /* until it is heard again */
        goto on;
    }
    mac = AT(skb, SKB_MAC, const u8 *);
    wlan = wlan_of(dev);
    net = wlan < 0 ? 0 : nets[wlan];
    if ((net & DPI_GUARD) && serves(skb)) {
        kfree_skb(skb);
        return 0;
    }
    if (net & ~DPI_GUARD) {
        if ((mac[6] & 1) || !read_packet(skb, &p))
            goto on;
        name_ends(&p, mac, 1);
        if (net & (DPI_COUNT | DPI_PRIO))
            count(skb, &p, wlan, 1);
        if (p.k.proto == 17 && (net & DPI_BLOCK)) {
            if (port_is(p.dport, 443)) {
                kfree_skb(skb);          /* HTTP/3 hides the name: the client goes on with TCP */
                return 0;
            }
            if (port_is(p.dport, 53) && ask(skb, wlan))
                return 0;
        }
        if (names_host(&p)) {
            if ((net & DPI_BLOCK) && ask(skb, wlan))
                return 0;
            if (net & (DPI_COUNT | DPI_PRIO))
                say(skb, DPI_TELL, DPI_UP, wlan, 0);
        }
    }
    /* To a client: only a flow it began is known. */
    mac = AT(skb, SKB_MAC, const u8 *);
    if ((any & (DPI_COUNT | DPI_PRIO)) && !(mac[0] & 1)) {
        if (!(net & ~DPI_GUARD) && !read_packet(skb, &p))
            goto on;
        name_ends(&p, mac, 0);
        count(skb, &p, 0, 0);
        if (p.k.proto == 17 && port_is(p.sport, 53) && flow_of(&p.k, 0))
            say(skb, DPI_TELL, DPI_DOWN, 0, 0);
    }
on:
    return next_hook(port, skb);
}

/* ---- /proc/rmc_dpi ---- */

static void hear(void)
{
    u32 i;

    heard = jiffies;
    unanswered = 0;                      /* it may have missed the questions, and is there */
    for (any = 0, i = 0; i < DPI_WLANS; i++)
        any |= nets[i];
}

static void obey(const struct dpi_cmd *c)
{
    struct flow *f;
    u32 i;

    switch (c->op) {
    case DPI_VERDICT:
        for (i = 0; i < DPI_HELD; i++) {
            if (!held[i].skb || held[i].freed || held[i].id != c->id)
                continue;
            if (c->arg) {
                let_go(&held[i]);
            } else {
                kfree_skb(held[i].skb);
                held[i].skb = 0;
                waiting--;
            }
        }
        break;
    case DPI_NET:
        if (c->id >= DPI_WLANS)
            break;
        nets[c->id] = c->arg;
        hear();
        break;
    case DPI_CLASS:
        f = flow_of(&c->key, 0);
        if (f)
            f->f.key.tos = c->key.tos;
        break;
    }
}

static int proc_write(void *file, const char *from, unsigned long n, void *data)
{
    struct dpi_cmd c;
    unsigned long at;

    (void)file;
    (void)data;
    for (at = 0; at + sizeof(c) <= n; at += sizeof(c)) {
        if (from_user(&c, from + at, sizeof(c)))
            return -14;                  /* EFAULT */
        local_bh_disable();
        hear();
        obey(&c);
        if (waiting)
            let_old_go();
        local_bh_enable();               /* runs what let_go() put in the queue */
    }
    return n;
}

static int proc_read(char *page, char **start, long off, int size, int *eof, void *data)
{
    static u32 at;                       /* one reader, the program */
    int n = 0;

    (void)off;
    (void)data;
    local_bh_disable();
    hear();
    for (; at < FLOWS && n + (int)sizeof(struct dpi_flow) <= size; at++) {
        struct flow *f = &flows[at];

        if (!f->seen || (!f->f.up && !f->f.down))
            continue;
        copy(page + n, &f->f, sizeof(f->f));
        n += sizeof(f->f);
        f->f.up = f->f.down = 0;
    }
    if (!n)
        at = 0;
    local_bh_enable();
    /* A start below the page is what the file's position goes up by; the buffer is then the page from its beginning. */
    *start = (char *)1;
    *eof = 1;                            /* one call for each read() */
    return n;
}

static int shown(const char *fn, u32 word, u32 n)
{
    const u32 *p = (const u32 *)kallsyms_lookup_name(fn);
    u32 i;

    for (i = 0; p && i < n; i++)
        if ((p[i] & 0xfc00ffffu) == word)
            return 1;
    return 0;
}

int init_module(void)
{
    void *pde;
    u32 i;

    for (i = 0; i < sizeof(dpi_proof) / sizeof(dpi_proof[0]); i++)
        if (!shown(dpi_proof[i].fn, dpi_proof[i].word, dpi_proof[i].within)) {
            printk("rmc_dpi: another kernel (%s, %x)\n", dpi_proof[i].fn, dpi_proof[i].word);
            return -19;                  /* ENODEV */
        }
    if (!br_handle_frame_hook)
        return -19;
    lo = dev_get_by_name(init_net, "lo");    /* never goes, so its reference may stay */
    if (!lo)
        return -19;
    pde = create_proc_entry(DPI_PROC, 0600, 0);
    if (!pde) {
        put_dev(lo);
        return -12;                      /* ENOMEM */
    }
    AT(pde, PDE_READ, void *) = (void *)proc_read;
    AT(pde, PDE_WRITE, void *) = (void *)proc_write;
    next_hook = br_handle_frame_hook;
    br_handle_frame_hook = frame;
    printk("rmc_dpi: ready\n");
    return 0;
}

void cleanup_module(void)
{
    u32 i;

    remove_proc_entry(DPI_PROC, 0);      /* waits for a reader or writer */
    any = 0;
    br_handle_frame_hook = next_hook;
    synchronize_net();
    local_bh_disable();
    for (i = 0; i < DPI_HELD; i++)
        if (held[i].skb && !held[i].freed)
            kfree_skb(held[i].skb);
    local_bh_enable();
}
