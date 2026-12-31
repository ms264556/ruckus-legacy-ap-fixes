/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * rmc_gate_mod.c - the NAT and the closed internet side of an AP that is its Site's gateway, on firmware whose kernel has no netfilter
 * (ZoneDirector 9.12.3 on MIPS, Linux 2.6.32.24).
 *
 * The kernel hands every IP packet that is for the AP itself to ip_rcv, by a list of packet types. This module takes that place:
 *   from br1 (the LAN) to anywhere else: the packet goes out at br0 with the AP's address and a port of its own;
 *   from br0 (the internet side): an answer to one of those goes back to its client, an answer to the AP itself goes on, and
 *   everything else is dropped. DNS questions to the AP's LAN address go to the servers of the internet side. IPv6 on br0: only neighbours, errors and DHCP.
 * Bridged networks never come by here. The kernel's own forwarding stays off, so without the module nothing is routed.
 * /proc/rmc_gate takes the addresses (struct gate_net) and shows the counters. Until it is told, br0 is closed and nothing is routed.
 *
 * One CPU, no preemption: local_bh_disable() is all the locking there is. No kernel headers either, so each offset is
 * used only after the kernel's own code shows it (gate_proof).
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

extern volatile unsigned long jiffies;
extern int printk(const char *fmt, ...);
extern int sprintf(char *to, const char *fmt, ...);
extern unsigned long kallsyms_lookup_name(const char *name);
extern void local_bh_disable(void);
extern void local_bh_enable(void);
extern void synchronize_net(void);
extern void *dev_alloc_skb(unsigned int len);
extern unsigned char *skb_put(void *skb, unsigned int len);
extern int dev_queue_xmit(void *skb);
extern void kfree_skb(void *skb);
extern int skb_copy_bits(const void *skb, int offset, void *to, int len);
extern void *dev_get_by_name(void *net, const char *name);
extern void dev_add_pack(void *pt);
extern void dev_remove_pack(void *pt);
extern void arp_send(int type, int ptype, u32 dest_ip, void *dev, u32 src_ip, const u8 *dest_hw, const u8 *src_hw, const u8 *target_hw);
extern char init_net[];
extern void *create_proc_entry(const char *name, u16 mode, void *parent);
extern void remove_proc_entry(const char *name, void *parent);

struct pack {                            /* struct packet_type */
    u16 type, pad;
    void *dev;
    int (*func)(void *skb, void *dev, struct pack *pt, void *orig);
    void *gso[4], *priv;
    struct pack_list { struct pack_list *next, *prev; } list;
};

struct gate_net { u32 wan, mask, gw, lan, lan_mask, dns[2]; };

#define HZ           1000
#define PROC         "rmc_gate"

/* struct sk_buff */
#define SKB_DEV      0x18
#define SKB_LEN      0x54
#define SKB_DATA_LEN 0x58
#define SKB_FLAGS    0x68                /* pkt_type is 0x00e00000 of it */
#define SKB_PROTOCOL 0x6a
#define SKB_TRANS    0x88
#define SKB_NET      0x8c
#define SKB_MAC      0x90
#define SKB_TAIL     0x94
#define SKB_DATA     0xa0
#define PKT_TYPE(s)  ((AT(s, SKB_FLAGS, u32) >> 21) & 7)
#define PKT_HOST     0
#define PKT_OUTGOING 4
/* struct net_device, struct proc_dir_entry */
#define DEV_ADDR     0x154               /* a pointer */
#define DEV_REFCNT   0x1dc
#define PDE_READ     0x40
#define PDE_WRITE    0x44

#define AT(p, off, type) (*(type *)((u8 *)(p) + (off)))

/* Where the kernel uses each offset: the word with its registers masked out, within so many words of the function. */
#define ANY_BASE     0xfc00ffffu
static const struct { const char *fn; u32 word, within, mask; } gate_proof[] = {
    { "eth_type_trans",    0xac000000u | SKB_DEV,       16,  ANY_BASE },   /* sw */
    { "eth_type_trans",    0xac000000u | SKB_MAC,       16,  ANY_BASE },
    { "eth_type_trans",    0x8c000000u | DEV_ADDR,      32,  ANY_BASE },   /* lw */
    { "eth_type_trans",    0x7c00bd44u,                 100, 0xfc00ffffu },/* ins , , 21, 3: pkt_type */
    { "eth_type_trans",    0x8c000000u | SKB_FLAGS,     100, ANY_BASE },
    { "netif_receive_skb", 0x94000000u | SKB_PROTOCOL,  224, ANY_BASE },   /* lhu */
    { "netif_receive_skb", 0xac000000u | SKB_NET,       160, ANY_BASE },
    { "netif_receive_skb", 0xac000000u | SKB_TRANS,     160, ANY_BASE },
    { "ip_local_deliver",  0x8c000000u | SKB_NET,       16 , ANY_BASE },
    { "skb_copy_bits",     0x8c000000u | SKB_LEN,       32,  ANY_BASE },
    { "skb_copy_bits",     0x8c000000u | SKB_DATA_LEN,  32,  ANY_BASE },
    { "dev_alloc_skb",     0xac000000u | SKB_DATA,      24,  ANY_BASE },
    { "dev_alloc_skb",     0xac000000u | SKB_TAIL,      24,  ANY_BASE },
    { "dev_get_by_name",   0x24000000u | DEV_REFCNT,    10,  ANY_BASE },   /* addiu */
    { "proc_file_read",    0x8c000000u | PDE_READ,      96,  ANY_BASE },
    { "proc_file_write",   0x8c000000u | PDE_WRITE,     16,  ANY_BASE },
    /* struct packet_type: the list at 32, type at 0. func, at 8, is shown by finding ip_rcv there. */
    { "dev_add_pack",      0xac000000u | 32,            40,  ANY_BASE },
    { "dev_add_pack",      0xac000000u | 36,            40,  ANY_BASE },
};

#define CONNS        4096                /* with the hash heads 200 kB */
#define HEADS        2048                /* a power of 2 */
#define PORT_FIRST   10240               /* the AP's own go from 32768 on */
#define PORTS        22000
#define FRAGS        32
#define HOPS         32

enum { REPLIED = 1, FIN_OUT = 2, FIN_IN = 4, RESET = 8, OWN = 16, DNS = 32 };

/* A connection. One of the AP's own has only what it is found by from br0. Index 0 is none. */
static struct conn {
    unsigned long seen;
    u32 lip, rip;                        /* the client and the other end */
    u16 lport, rport, wport;             /* wport: the AP's */
    u16 next_out, next_in;
    u8 proto, flags;                     /* proto 0: free */
    u8 mac[6];
} conns[CONNS];
static u16 outs[HEADS], ins[HEADS];
static u32 hand = 1;

/* Later fragments have no ports: they go where the first one went. */
static struct frag { u32 src, dst, conn; unsigned long at; u16 id; u8 proto; } frags[FRAGS];
static u32 frag_at;

/* Whom the AP sends to on br0: its gateway, and what is on that network. */
static struct hop { u32 ip; unsigned long used, asked, known; u8 mac[6]; } hops[HOPS];

static struct gate_net net;
static void *wan_dev, *lan_dev;
static struct pack *ip4_pack, *ip6_pack;
static int (*ip4_next)(void *, void *, struct pack *, void *), (*ip6_next)(void *, void *, struct pack *, void *);
static u8 sending, dns_now, dns_open;   /* the DNS server in use, and the questions since its last answer */
static u32 seed;
static struct { u32 out, in, own, shut, full, waits, odd, shut6; } n;

static void copy(void *to, const void *from, u32 len)
{
    u8 *t = to;
    const u8 *f = from;

    while (len--)
        *t++ = *f++;
}

static u32 get32(const u8 *p) { return (u32)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static u32 get16(const u8 *p) { return (u32)p[0] << 8 | p[1]; }
static void put16(u8 *p, u32 v) { p[0] = v >> 8; p[1] = v; }
static void put32(u8 *p, u32 v) { put16(p, v >> 16); put16(p + 2, v); }

static void put_dev(void *dev)
{
#ifdef GATE_TEST
    AT(dev, DEV_REFCNT, int)--;
#else
    int t, *count = &AT(dev, DEV_REFCNT, int);

    __asm__ __volatile__("1: ll %0, %1\n\taddiu %0, %0, -1\n\tsc %0, %1\n\tbeqz %0, 1b\n\tnop" : "=&r" (t), "+m" (*count));
#endif
}

/* Copies len bytes a program gave; the bytes left over are returned. The kernel's own routine, which survives a bad address. */
static u32 from_user(void *to, const void *from, u32 len)
{
#ifdef GATE_TEST
    copy(to, from, len);
    return 0;
#else
    extern char __copy_user[];
    register void *a0 __asm__("$4") = to;
    register const void *a1 __asm__("$5") = from;
    register u32 a2 __asm__("$6") = len;

    if ((u32)from >= 0x80000000u || (u32)from + len >= 0x80000000u)
        return len;
    __asm__ __volatile__(".set push\n\t.set noreorder\n\t.set noat\n\tla $1, __copy_user\n\tjalr $1\n\taddu $1, %1, %2\n\t.set pop"
                         : "+r" (a0), "+r" (a1), "+r" (a2) : "i" (__copy_user)
                         : "$2", "$3", "$8", "$9", "$10", "$11", "$12", "$13", "$14", "$15", "$24", "$25", "$31", "memory");
    return a2;
#endif
}

/* ---- checksums ---- */

/* The checksum at p after the 16 bits was became now (RFC 1624). */
static void fix16(u8 *p, u32 was, u32 now)
{
    u32 s = (~get16(p) & 0xffff) + (~was & 0xffff) + now;

    s = (s & 0xffff) + (s >> 16);
    s = (s & 0xffff) + (s >> 16);
    put16(p, ~s);
}

static void fix32(u8 *p, u32 was, u32 now)
{
    fix16(p, was >> 16, now >> 16);
    fix16(p, was & 0xffff, now & 0xffff);
}

static u32 sum(const u8 *p, u32 len)
{
    u32 s = 0;

    for (; len > 1; p += 2, len -= 2) {
        s += get16(p);
        if (s >> 31)
            s = (s & 0xffff) + (s >> 16);
    }
    if (len)
        s += (u32)*p << 8;
    while (s >> 16)
        s = (s & 0xffff) + (s >> 16);
    return ~s & 0xffff;
}

/* ---- packets ---- */

struct packet {
    u8 *ip;
    u32 len, l4, src, dst;               /* the IP packet's length and that of its header */
    u16 sport, dport;                    /* an echo's number is both; 0 for protocols without */
    u8 proto, icmp;                      /* icmp: 1 echo, 2 an error, 3 the rest */
    u8 later, more;                      /* a fragment after the first; one that has others after it */
};

/* Reads the headers of the packet at ip, of which have bytes can be read. 0: not one to route or let in. An error's own packet is cut short. */
static int read_packet(u8 *ip, u32 have, int inner, struct packet *p)
{
    u32 off, room;
    const u8 *t;

    if (have < 20 || ip[0] >> 4 != 4)
        return 0;
    p->ip = ip;
    p->l4 = (ip[0] & 15) * 4;
    p->len = get16(ip + 2);
    if (p->l4 < 20 || p->l4 > have || p->len < p->l4 || (!inner && p->len > have))
        return 0;
    p->proto = ip[9];
    p->src = get32(ip + 12);
    p->dst = get32(ip + 16);
    p->sport = p->dport = p->icmp = 0;
    off = get16(ip + 6);
    p->later = (off & 0x1fff) != 0;
    p->more = (off & 0x2000) != 0;
    if (!p->proto)
        return 0;
    if (p->later)
        return 1;
    room = (inner ? have : p->len) - p->l4;
    t = ip + p->l4;
    if (p->proto == 6 || p->proto == 17) {
        if (room < (inner || p->proto == 17 ? 8u : 20u))
            return 0;
        p->sport = get16(t);
        p->dport = get16(t + 2);
    } else if (p->proto == 1) {
        if (room < 8)
            return 0;
        if (t[0] == 8 || !t[0]) {
            p->icmp = 1;
            p->sport = p->dport = get16(t + 4);
        } else {
            p->icmp = t[0] == 3 || t[0] == 4 || t[0] == 11 || t[0] == 12 ? 2 : 3;
        }
    }
    return 1;
}

/* Changes one end of the packet: at 12 the source with its port, at 16 the destination with its. */
static void rewrite(const struct packet *p, int at, u32 ip, u32 port, int inner)
{
    u8 *h = p->ip, *t = h + p->l4, *c = 0;
    u32 was = get32(h + at);

    fix32(h + 10, was, ip);
    put32(h + at, ip);
    if (p->later)
        return;
    if (p->proto == 6 && !inner)         /* an error quotes 8 bytes, without it */
        c = t + 16;
    else if (p->proto == 17 && get16(t + 6))
        c = t + 6;
    if (c)
        fix32(c, was, ip);
    if (p->proto == 6 || p->proto == 17) {
        u8 *q = t + (at == 12 ? 0 : 2);

        if (c)
            fix16(c, get16(q), port);
        put16(q, port);
        if (p->proto == 17 && c && !get16(c))
            put16(c, 0xffff);
    } else if (p->icmp == 1) {
        fix16(t + 2, get16(t + 4), port);
        put16(t + 4, port);
    }
}

/* ---- connections ---- */

static u32 hash(u32 a, u32 b, u32 c)
{
    a = (a ^ seed) * 0x9e3779b1u;
    a = (a ^ a >> 15 ^ b) * 0x85ebca77u;
    a = (a ^ a >> 13 ^ c) * 0xc2b2ae3du;
    return (a ^ a >> 16) & (HEADS - 1);
}

static u16 *out_head(u8 proto, u32 lip, u16 lport, u32 rip, u16 rport) { return &outs[hash(lip ^ proto, rip, (u32)lport << 16 | rport)]; }
static u16 *in_head(u8 proto, u16 wport, u32 rip, u16 rport) { return &ins[hash(rip, proto, (u32)wport << 16 | rport)]; }

static u32 life(const struct conn *c)
{
    if (c->flags & RESET)
        return 10u * HZ;
    if (c->proto == 6)
        return (c->flags & (FIN_OUT | FIN_IN)) == (FIN_OUT | FIN_IN) ? 60u * HZ : c->flags & REPLIED ? 7200u * HZ : 60u * HZ;
    if (c->proto == 1)
        return 30u * HZ;
    return c->flags & REPLIED ? 180u * HZ : c->flags & OWN ? 60u * HZ : 30u * HZ;
}

static int over(const struct conn *c) { return jiffies - c->seen > life(c); }

static struct conn *find_in(u8 proto, u16 wport, u32 rip, u16 rport)
{
    u32 i;

    for (i = *in_head(proto, wport, rip, rport); i; i = conns[i].next_in)
        if (conns[i].wport == wport && conns[i].rport == rport && conns[i].rip == rip && conns[i].proto == proto)
            return over(&conns[i]) ? 0 : &conns[i];
    return 0;
}

static struct conn *find_out(const struct packet *p)
{
    u32 i;

    for (i = *out_head(p->proto, p->src, p->sport, p->dst, p->dport); i; i = conns[i].next_out)
        if (conns[i].lip == p->src && conns[i].lport == p->sport && conns[i].rip == p->dst && conns[i].rport == p->dport && conns[i].proto == p->proto)
            return over(&conns[i]) ? 0 : &conns[i];
    return 0;
}

static void end(struct conn *c)
{
    u16 me = c - conns, *at;

    for (at = in_head(c->proto, c->wport, c->rip, c->rport); *at; at = &conns[*at].next_in)
        if (*at == me) {
            *at = c->next_in;
            break;
        }
    if (!(c->flags & OWN))
        for (at = out_head(c->proto, c->lip, c->lport, c->rip, c->rport); *at; at = &conns[*at].next_out)
            if (*at == me) {
                *at = c->next_out;
                break;
            }
    c->proto = 0;
}

/* A free place. Of 64 in a row that are all in use the one that is worth the least goes: no answer yet, closing, then the longest silent. */
static struct conn *place(void)
{
    struct conn *c, *worst = 0;
    u32 i, k, worst_rank = 0;

    for (i = 0; i < 64; i++) {
        c = &conns[hand];
        hand = hand + 1 < CONNS ? hand + 1 : 1;
        if (!c->proto)
            return c;
        if (over(c)) {
            end(c);
            return c;
        }
        k = jiffies - c->seen;
        if (k > 0x0fffffff)
            k = 0x0fffffff;
        if (!(c->flags & REPLIED) || c->flags & (FIN_OUT | FIN_IN | RESET))
            k += 0x40000000;
        else if (c->proto != 6)
            k += 0x20000000;
        if (c->flags & OWN)
            k >>= 1;
        if (!worst || k > worst_rank) {
            worst = c;
            worst_rank = k;
        }
    }
    n.full++;
    end(worst);
    return worst;
}

static struct conn *begin(const struct packet *p, u32 lip, u16 lport, u16 wport, u8 flags)
{
    struct conn *c = place();
    u16 *head;

    c->proto = p->proto;
    c->flags = flags;
    c->lip = lip;
    c->lport = lport;
    c->rip = p->dst;
    c->rport = p->dport;
    c->wport = wport;
    c->seen = jiffies;
    /* An echo's answer has the number the AP sent on both sides. */
    if (p->proto == 1)
        c->rport = 0;
    head = in_head(c->proto, c->wport, c->rip, c->rport);
    c->next_in = *head;
    *head = c - conns;
    c->next_out = 0;
    if (!(flags & OWN)) {
        head = out_head(c->proto, c->lip, c->lport, c->rip, c->rport);
        c->next_out = *head;
        *head = c - conns;
    }
    return c;
}

/* A client's new connection, with a port of the AP's that is free towards that other end. */
static struct conn *begin_out(const struct packet *p)
{
    u32 i, port, at;

    if (p->proto != 6 && p->proto != 17 && p->proto != 1)
        return find_in(p->proto, 0, p->dst, 0) ? 0 : begin(p, p->src, 0, 0, 0);     /* one client at a time for each other end */
    at = (p->sport * 31u + p->src * 7u + seed) % PORTS;
    for (i = 0; i < 128; i++) {
        port = PORT_FIRST + (at + i * 173) % PORTS;
        if (!find_in(p->proto, port, p->dst, p->dport))
            return begin(p, p->src, p->sport, port, 0);
    }
    n.full++;
    return 0;
}

static void tcp_flags(struct conn *c, const struct packet *p, int out)
{
    u8 f;

    if (p->proto != 6 || p->later)
        return;
    f = p->ip[p->l4 + 13];
    if (f & 2) {                         /* SYN: the same ports again */
        c->flags &= ~(FIN_OUT | FIN_IN | RESET);
        if (out)
            c->flags &= ~REPLIED;
    }
    if (f & 1)
        c->flags |= out ? FIN_OUT : FIN_IN;
    if (f & 4)
        c->flags |= RESET;
}

static void keep_frag(const struct packet *p, const struct conn *c)
{
    struct frag *f = &frags[frag_at++ % FRAGS];

    f->src = p->src;
    f->dst = p->dst;
    f->id = get16(p->ip + 4);
    f->proto = p->proto;
    f->conn = c - conns;
    f->at = jiffies;
}

static struct conn *find_frag(const struct packet *p)
{
    u32 i;

    for (i = 0; i < FRAGS; i++) {
        struct frag *f = &frags[i];

        if (f->conn && f->src == p->src && f->dst == p->dst && f->id == get16(p->ip + 4) && f->proto == p->proto && jiffies - f->at < 30u * HZ
            && conns[f->conn].proto == p->proto)
            return &conns[f->conn];
    }
    return 0;
}

/* ---- sending ---- */

/* The MAC of ip on br0, or 0 while it is asked for: the client sends again. */
static const u8 *mac_of(u32 ip)
{
    struct hop *h = 0, *old = &hops[0];
    u32 i;

    for (i = 0; i < HOPS && !h; i++) {
        if (hops[i].ip == ip)
            h = &hops[i];
        else if (hops[i].ip ? old->ip && jiffies - hops[i].used > jiffies - old->used : old->ip != 0)
            old = &hops[i];
    }
    if (!h) {
        h = old;
        h->ip = ip;
        h->known = 0;
        h->asked = jiffies - HZ;
    }
    h->used = jiffies;
    if ((!h->known || jiffies - h->known > 45u * HZ) && jiffies - h->asked >= HZ) {
        h->asked = jiffies;
        sending = 1;
        arp_send(1, 0x0806, ip, wan_dev, net.wan, 0, 0, 0);
        sending = 0;
    }
    if (h->known && jiffies - h->known > 90u * HZ)
        h->known = 0;
    return h->known ? h->mac : 0;
}

/* A new frame with the IP packet of skb, to be changed and sent: nothing of the old one's marks goes along. */
static void *again(void *skb, u32 len, struct packet *p)
{
    void *s = dev_alloc_skb(2 + 14 + len + 2);
    u8 *f;

    if (!s)
        return 0;
    AT(s, SKB_DATA, u8 *) += 2;          /* the IP header on a word */
    AT(s, SKB_TAIL, u8 *) += 2;
    f = skb_put(s, 14 + len);
    if (skb_copy_bits(skb, 0, f + 14, len) || !read_packet(f + 14, len, 0, p)) {
        kfree_skb(s);
        return 0;
    }
    AT(s, SKB_NET, u8 *) = f + 14;
    AT(s, SKB_TRANS, u8 *) = f + 14 + p->l4;
    return s;
}

static void send(void *s, void *dev, const u8 *mac)
{
    u8 *f = AT(s, SKB_DATA, u8 *);

    copy(f, mac, 6);
    copy(f + 6, AT(dev, DEV_ADDR, const u8 *), 6);
    f[12] = 0x08;
    f[13] = 0;
    AT(s, SKB_PROTOCOL, u16) = 0x0800;
    AT(s, SKB_DEV, void *) = dev;
    sending = 1;
    dev_queue_xmit(s);
    sending = 0;
}

/* One hop less. */
static void age(u8 *ip)
{
    fix16(ip + 10, get16(ip + 8), get16(ip + 8) - 0x100);
    ip[8]--;
}

/* ---- the two sides ---- */

/* The connection an ICMP error is about; q is the packet it quotes. */
static struct conn *error_in(const struct packet *p, struct packet *q)
{
    u8 *t = p->ip + p->l4 + 8;

    if (p->later || p->len < p->l4 + 28 || !read_packet(t, p->len - p->l4 - 8, 1, q) || q->later || q->icmp > 1)
        return 0;
    return find_in(q->proto, q->sport, q->dst, q->proto == 1 ? 0 : q->dport);
}

/* From br0. 0: the AP's own, which the kernel takes. */
static int from_wan(void *skb)
{
    u32 len = AT(skb, SKB_LEN, u32) - AT(skb, SKB_DATA_LEN, u32);
    struct packet p, q;
    struct conn *c;
    void *s;

    if (AT(skb, SKB_DATA_LEN, u32) > AT(skb, SKB_LEN, u32) || !read_packet(AT(skb, SKB_DATA, u8 *), len, 0, &p))
        goto shut;
    if (p.later)
        c = find_frag(&p);
    else if (p.icmp == 2)
        c = error_in(&p, &q);
    else if (p.icmp == 3 || (p.icmp && p.ip[p.l4] != 0))
        c = 0;                           /* a ping of the AP, and what else asks */
    else
        c = find_in(p.proto, p.dport, p.src, p.icmp ? 0 : p.sport);
    if (!c) {
        if (p.proto == 17 && !p.later && p.sport == 67 && p.dport == 68)
            return 0;
        goto shut;
    }
    if (p.icmp != 2) {
        c->seen = jiffies;
        c->flags |= REPLIED;
        tcp_flags(c, &p, 0);
        if (p.more && !p.later)
            keep_frag(&p, c);
    }
    if (c->flags & OWN) {
        n.own++;
        return 0;
    }
    if (p.dst != net.wan || PKT_TYPE(skb) != PKT_HOST || p.ip[8] < 2)
        goto shut;
    s = again(skb, p.len, &p);
    if (s) {
        if (p.icmp == 2) {
            u8 *t = p.ip + p.l4;

            error_in(&p, &q);
            rewrite(&q, 12, c->lip, c->lport, 1);
            if (c->flags & DNS)
                rewrite(&q, 16, net.lan, 53, 1);
            put16(t + 2, 0);
            put16(t + 2, sum(t, p.len - p.l4));
        }
        rewrite(&p, 16, c->lip, c->lport, 0);
        if (c->flags & DNS && p.icmp != 2) {
            rewrite(&p, 12, net.lan, 53, 0);
            dns_open = 0;
        }
        age(p.ip);
        n.in++;
        send(s, lan_dev, c->mac);
    }
    kfree_skb(skb);
    return 1;
shut:
    n.shut++;
    kfree_skb(skb);
    return 1;
}

/* The server a question to the AP goes to: the one it went to before, or the one in use. After four without an answer the other is. */
static u32 dns_server(const struct packet *p)
{
    struct packet q = *p;
    u32 i;

    for (i = 0; i < 2 && net.dns[i]; i++) {
        q.dst = net.dns[i];
        if (find_out(&q))
            break;
    }
    if (i == 2 || !net.dns[i]) {
        if (dns_open >= 4 && net.dns[1]) {
            dns_now ^= 1;
            dns_open = 0;
        }
        i = net.dns[1] ? dns_now : 0;
        if (dns_open < 255)
            dns_open++;
    }
    return net.dns[i];
}

/* From br1. 0: for the AP. */
static int from_lan(void *skb)
{
    u32 len = AT(skb, SKB_LEN, u32) - AT(skb, SKB_DATA_LEN, u32), top;
    const u8 *mac;
    struct packet p;
    struct conn *c;
    void *s;
    u32 dns = 0;

    if (!net.wan || AT(skb, SKB_DATA_LEN, u32) > AT(skb, SKB_LEN, u32) || PKT_TYPE(skb) != PKT_HOST)
        return 0;
    if (!read_packet(AT(skb, SKB_DATA, u8 *), len, 0, &p))
        return 0;
    if (p.dst == net.lan && net.dns[0] && !p.later && (p.proto == 17 || p.proto == 6) && p.dport == 53)
        p.dst = dns = dns_server(&p);
    top = p.dst >> 24;
    if (p.dst == net.wan || !((p.dst ^ net.lan) & net.lan_mask) || top >= 224 || top == 127 || !top || p.dst >> 16 == 0xa9fe)
        return 0;
    if ((p.src ^ net.lan) & net.lan_mask || p.src == net.lan || p.ip[8] < 2)
        goto drop;
    if (p.icmp > 1) {                    /* a client's own error about an answer: the other end does not need it */
        n.odd++;
        goto drop;
    }
    if (!((p.dst ^ net.wan) & net.mask) && (p.dst & ~net.mask) == ~net.mask)
        goto drop;                       /* that network's broadcast address */
    if (!((p.dst ^ net.wan) & net.mask))
        mac = mac_of(p.dst);
    else
        mac = net.gw ? mac_of(net.gw) : 0;
    if (!mac) {
        n.waits++;
        goto drop;
    }
    if (p.later) {
        c = find_frag(&p);
    } else {
        if (p.icmp)
            p.dport = 0;
        c = find_out(&p);
        if (!c) {
            if (p.proto == 6 && p.ip[p.l4 + 13] & 4)
                goto drop;
            c = begin_out(&p);
            if (c && dns)
                c->flags |= DNS;
        }
    }
    if (!c)
        goto drop;
    c->seen = jiffies;
    copy(c->mac, AT(skb, SKB_MAC, u8 *) + 6, 6);
    tcp_flags(c, &p, 1);
    if (p.more && !p.later)
        keep_frag(&p, c);
    s = again(skb, p.len, &p);
    if (s) {
        rewrite(&p, 12, net.wan, c->wport, 0);
        if (dns)
            rewrite(&p, 16, dns, 53, 0);
        age(p.ip);
        n.out++;
        send(s, wan_dev, mac);
    }
drop:
    kfree_skb(skb);
    return 1;
}

static int ip4_in(void *skb, void *dev, struct pack *pt, void *orig)
{
    if ((dev == wan_dev && from_wan(skb)) || (dev == lan_dev && from_lan(skb)))
        return 0;
    return ip4_next(skb, dev, pt, orig);
}

static int ip6_in(void *skb, void *dev, struct pack *pt, void *orig)
{
    const u8 *d = AT(skb, SKB_DATA, u8 *);
    u32 len = AT(skb, SKB_LEN, u32) - AT(skb, SKB_DATA_LEN, u32);

    if (dev == wan_dev) {
        if (AT(skb, SKB_DATA_LEN, u32) <= AT(skb, SKB_LEN, u32) && len >= 48
            && ((d[6] == 58 && ((d[40] >= 1 && d[40] <= 4) || (d[40] >= 130 && d[40] <= 136))) || (d[6] == 17 && get16(d + 40) == 547 && get16(d + 42) == 546)))
            return ip6_next(skb, dev, pt, orig);
        n.shut6++;
        kfree_skb(skb);
        return 0;
    }
    return ip6_next(skb, dev, pt, orig);
}

/* What the AP itself sends on br0: its answers may come in. */
static int own_out(void *skb, void *dev, struct pack *pt, void *orig)
{
    u32 len = AT(skb, SKB_LEN, u32) - AT(skb, SKB_DATA_LEN, u32);
    u8 *f = AT(skb, SKB_MAC, u8 *);
    struct packet p;
    struct conn *c;

    (void)dev;
    (void)pt;
    (void)orig;
    if (!sending && PKT_TYPE(skb) == PKT_OUTGOING && AT(skb, SKB_PROTOCOL, u16) == 0x0800 && f == AT(skb, SKB_DATA, u8 *) && len > 34
        && AT(skb, SKB_DATA_LEN, u32) < AT(skb, SKB_LEN, u32)) {
        /* What is in other pages is not needed: only the headers are read. */
        u32 all = AT(skb, SKB_LEN, u32) - 14;

        if (read_packet(f + 14, all, 0, &p) && !p.later && p.icmp < 2 && len >= 14 + p.l4 + (p.proto == 6 ? 20u : 8u) && !(p.icmp && !f[14 + p.l4])) {
            if (p.icmp)
                p.dport = 0;
            c = find_in(p.proto, p.sport, p.dst, p.dport);
            if (!c && !(p.proto == 6 && f[14 + p.l4 + 13] & 4))
                c = begin(&p, 0, 0, p.sport, OWN);
            if (c && c->flags & OWN) {
                c->seen = jiffies;
                tcp_flags(c, &p, 1);
            }
        }
    }
    kfree_skb(skb);
    return 0;
}

/* Answers to mac_of(). */
static int arp_in(void *skb, void *dev, struct pack *pt, void *orig)
{
    const u8 *a = AT(skb, SKB_DATA, const u8 *);
    u32 i;

    (void)dev;
    (void)pt;
    (void)orig;
    if (AT(skb, SKB_LEN, u32) - AT(skb, SKB_DATA_LEN, u32) >= 28 && PKT_TYPE(skb) == PKT_HOST && get16(a + 2) == 0x0800 && a[4] == 6 && a[5] == 4
        && get32(a + 24) == net.wan && net.wan && !(a[8] & 1))
        for (i = 0; i < HOPS; i++)
            if (hops[i].ip && hops[i].ip == get32(a + 14)) {
                copy(hops[i].mac, a + 8, 6);
                hops[i].known = jiffies ? jiffies : 1;
            }
    kfree_skb(skb);
    return 0;
}

static struct pack arp_pack = { .type = 0x0806, .func = arp_in }, out_pack = { .type = 3 /* ETH_P_ALL */, .func = own_out }, probe;

/* ---- /proc/rmc_gate ---- */

static int proc_write(void *file, const char *from, unsigned long len, void *data)
{
    struct gate_net a;
    u32 i;

    (void)file;
    (void)data;
    if (len != sizeof(a))
        return -22;                      /* EINVAL */
    if (from_user(&a, from, sizeof(a)))
        return -14;                      /* EFAULT */
    local_bh_disable();
    if (a.wan != net.wan || a.lan != net.lan || a.lan_mask != net.lan_mask)
        for (i = 1; i < CONNS; i++)      /* another address: the clients' connections are lost */
            if (conns[i].proto && !(conns[i].flags & OWN))
                end(&conns[i]);
    if (a.wan != net.wan || a.gw != net.gw)
        for (i = 0; i < HOPS; i++)
            hops[i].ip = 0;
    net = a;
    if (net.wan && net.gw)
        mac_of(net.gw);
    local_bh_enable();
    return len;
}

static int proc_read(char *page, char **start, long off, int size, int *eof, void *data)
{
    u32 i, own = 0, nat = 0;
    int len;

    (void)start;
    (void)size;
    (void)data;
    *eof = 1;
    if (off)
        return 0;
    local_bh_disable();
    for (i = 1; i < CONNS; i++)
        if (conns[i].proto && !over(&conns[i])) {
            if (conns[i].flags & OWN)
                own++;
            else
                nat++;
        }
    if (net.wan && net.gw)
        mac_of(net.gw);                  /* known before a client needs it */
    len = sprintf(page, "%s\nconnections %u own %u\nout %u in %u own %u\nshut %u shut6 %u full %u waits %u odd %u\n",
                  net.wan ? "routes" : "closed", nat, own, n.out, n.in, n.own, n.shut, n.shut6, n.full, n.waits, n.odd);
    local_bh_enable();
    return len;
}

/* ---- in and out ---- */

static int shown(const char *fn, u32 word, u32 count, u32 mask)
{
    const u32 *p = (const u32 *)kallsyms_lookup_name(fn);
    u32 i;

    for (i = 0; p && i < count; i++)
        if ((p[i] & mask) == (word & mask))
            return 1;
    return 0;
}

/* The kernel's entry of that type whose function is fn. */
static struct pack *find_pack(u16 type, const char *fn)
{
    unsigned long want = kallsyms_lookup_name(fn);
    struct pack_list *l;
    struct pack *found = 0;
    u32 i = 0;

    if (!want)
        return 0;
    probe.type = type;
    probe.dev = lan_dev;                 /* never given a packet that counts: it is gone in a moment */
    probe.func = arp_in;
    local_bh_disable();
    dev_add_pack(&probe);
    for (l = probe.list.next; l != &probe.list && i++ < 64; l = l->next) {
        struct pack *p = (struct pack *)((u8 *)l - 32);

        if (p->type == type && (unsigned long)p->func == want)
            found = p;
    }
    local_bh_enable();
    dev_remove_pack(&probe);
    return found;
}

int init_module(void)
{
    void *pde;
    u32 i;

    if (sizeof(struct pack) != 40 || (u8 *)&probe.list - (u8 *)&probe != 32)
        return -19;                      /* ENODEV */
    for (i = 0; i < sizeof(gate_proof) / sizeof(gate_proof[0]); i++)
        if (!shown(gate_proof[i].fn, gate_proof[i].word, gate_proof[i].within, gate_proof[i].mask)) {
            printk("rmc_gate: another kernel (%s, %x)\n", gate_proof[i].fn, gate_proof[i].word);
            return -19;
        }
    seed = jiffies * 0x9e3779b1u;
    wan_dev = dev_get_by_name(init_net, "br0");
    lan_dev = dev_get_by_name(init_net, "br1");
    if (!wan_dev || !lan_dev)
        goto no;
    ip4_pack = find_pack(0x0800, "ip_rcv");
    ip6_pack = find_pack(0x86dd, "ipv6_rcv");
    if (!ip4_pack || (!ip6_pack && kallsyms_lookup_name("ipv6_rcv")))
        goto no;
    pde = create_proc_entry(PROC, 0600, 0);
    if (!pde)
        goto no;
    AT(pde, PDE_READ, void *) = (void *)proc_read;
    AT(pde, PDE_WRITE, void *) = (void *)proc_write;
    seed ^= (u32)pde ^ get32(AT(wan_dev, DEV_ADDR, const u8 *) + 2);
    out_pack.dev = arp_pack.dev = wan_dev;
    dev_add_pack(&out_pack);
    dev_add_pack(&arp_pack);
    local_bh_disable();
    ip4_next = ip4_pack->func;
    ip4_pack->func = ip4_in;
    if (ip6_pack) {
        ip6_next = ip6_pack->func;
        ip6_pack->func = ip6_in;
    }
    local_bh_enable();
    printk("rmc_gate: ready\n");
    return 0;
no:
    if (wan_dev)
        put_dev(wan_dev);
    if (lan_dev)
        put_dev(lan_dev);
    printk("rmc_gate: no place in this kernel\n");
    return -19;
}

void cleanup_module(void)
{
    remove_proc_entry(PROC, 0);          /* waits for a reader or writer */
    local_bh_disable();
    ip4_pack->func = ip4_next;
    if (ip6_pack)
        ip6_pack->func = ip6_next;
    local_bh_enable();
    dev_remove_pack(&out_pack);
    dev_remove_pack(&arp_pack);
    synchronize_net();
    put_dev(wan_dev);
    put_dev(lan_dev);
}
