/* SPDX-License-Identifier: GPL-2.0-only */
/* test_gate.c - runs rmc_gate_mod.c against a stand-in for the kernel; 32-bit big-endian, so built for MIPS and run by qemu-mips. */
#define GATE_TEST
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define printk quiet
#define init_module start_module
#define cleanup_module stop_module
#include "../../src/gate/rmc_gate_mod.c"

volatile unsigned long jiffies = 0xfffff000;             /* wraps soon */
char init_net[4];
static int failed, alive, arps, count_ok;
static u32 arp_for, code[256];
static u8 hw_wan[6] = { 2, 0, 0, 0, 0, 0xa }, hw_lan[6] = { 2, 0, 0, 0, 0, 0xb }, pde[0x80] __attribute__((aligned(4)));
static u8 dev_wan[0x300] __attribute__((aligned(4))), dev_lan[0x300] __attribute__((aligned(4)));
static struct pack_list lists[2];                        /* by type, and all */
static void *sent[8]; static int sents;
static void *passed; static int pass6;

#define CHECK(c) do { count_ok++; if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failed = 1; } } while (0)

#include <stdarg.h>
static int loud;
int quiet(const char *f, ...) { va_list v; if (loud) { va_start(v, f); vprintf(f, v); va_end(v); } return 0; }
static int k_ip(void *s, void *d, struct pack *p, void *o) { (void)d; (void)p; (void)o; passed = s; return 0; }
static int k_ip6(void *s, void *d, struct pack *p, void *o) { (void)d; (void)p; (void)o; passed = s; pass6++; return 0; }
unsigned long kallsyms_lookup_name(const char *name) { return !strcmp(name, "ip_rcv") ? (unsigned long)k_ip : !strcmp(name, "ipv6_rcv") ? (unsigned long)k_ip6 : (unsigned long)code; }
void local_bh_disable(void) {}
void local_bh_enable(void) {}
void synchronize_net(void) {}
void *dev_alloc_skb(unsigned int len)
{
    u8 *s = calloc(1, 0x100), *b = malloc(len + 64);
    memset(b, 0xee, len + 64);
    alive++;
    AT(s, SKB_DATA, u8 *) = AT(s, SKB_TAIL, u8 *) = b + 32;
    AT(s, 0xf0, u8 *) = b;
    AT(s, 0xa8, int) = 1;
    return s;
}
unsigned char *skb_put(void *s, unsigned int len) { u8 *t = AT(s, SKB_TAIL, u8 *); AT(s, SKB_TAIL, u8 *) += len; AT(s, SKB_LEN, u32) += len; return t; }
void kfree_skb(void *s) { alive--; free(AT(s, 0xf0, void *)); free(s); }
int skb_copy_bits(const void *s, int o, void *to, int len) { memcpy(to, AT(s, SKB_DATA, u8 *) + o, len); return 0; }
int dev_queue_xmit(void *s) { sent[sents++ & 7] = s; return 0; }
void *dev_get_by_name(void *ns, const char *name) { (void)ns; u8 *d = !strcmp(name, "br0") ? dev_wan : dev_lan; AT(d, DEV_REFCNT, int)++; return d; }
void dev_add_pack(void *v) { struct pack *p = v; struct pack_list *h = &lists[p->type == 3]; p->list.next = h->next; p->list.prev = h; h->next->prev = &p->list; h->next = &p->list; }
void dev_remove_pack(void *v) { struct pack *p = v; p->list.next->prev = p->list.prev; p->list.prev->next = p->list.next; }
void arp_send(int t, int pt, u32 ip, void *dev, u32 src, const u8 *a, const u8 *b, const u8 *c) { (void)t; (void)pt; (void)dev; (void)src; (void)a; (void)b; (void)c; arps++; arp_for = ip; }
void *create_proc_entry(const char *name, u16 m, void *p) { (void)name; (void)m; (void)p; return pde; }
void remove_proc_entry(const char *name, void *p) { (void)name; (void)p; }

typedef int (*write_fn)(void *, const char *, unsigned long, void *);
typedef int (*read_fn)(char *, char **, long, int, int *, void *);
static struct pack kernel4 = { .type = 0x0800, .func = k_ip }, kernel6 = { .type = 0x86dd, .func = k_ip6 };

#define WAN 0xc0a80132u  /* 192.168.1.50/24 */
#define GW  0xc0a80101u
#define LAN 0xc0a84d01u  /* 192.168.77.1/24 */
#define C1  0xc0a84d0bu
#define C2  0xc0a84d0cu
#define WEB 0x08080808u

static const u8 STA1[6] = { 2, 1, 1, 1, 1, 1 }, STA2[6] = { 2, 2, 2, 2, 2, 2 }, GWM[6] = { 2, 9, 9, 9, 9, 9 };

static u32 l4sum(const u8 *ip, u32 len)                  /* 0 when right */
{
    static u8 b[4096];
    u32 l4 = (ip[0] & 15) * 4, k = len - l4;
    if (ip[9] == 1) return sum(ip + l4, k);
    memset(b, 0, 12); memcpy(b, ip + 12, 8); b[9] = ip[9]; put16(b + 10, k); memcpy(b + 12, ip + l4, k);
    return sum(b, k + 12);
}

/* An IP packet with right checksums; proto 1: sp is the type, dp the number. */
static u32 make(u8 *ip, u8 proto, u32 src, u32 dst, u16 sp, u16 dp, u8 flags, u32 body)
{
    u32 l4 = proto == 6 ? 20 : proto == 17 || proto == 1 ? 8 : 0, len = 20 + l4 + body, i;
    u8 *t = ip + 20;
    memset(ip, 0, len);
    ip[0] = 0x45; put16(ip + 2, len); put16(ip + 4, 77); ip[8] = 64; ip[9] = proto; put32(ip + 12, src); put32(ip + 16, dst); put16(ip + 10, sum(ip, 20));
    for (i = 0; i < body; i++) t[l4 + i] = i * 7;
    if (proto == 6) { put16(t, sp); put16(t + 2, dp); t[12] = 0x50; t[13] = flags; put16(t + 16, l4sum(ip, len)); }
    if (proto == 17) { put16(t, sp); put16(t + 2, dp); put16(t + 4, 8 + body); put16(t + 6, l4sum(ip, len)); }
    if (proto == 1) { t[0] = sp; put16(t + 4, dp); put16(t + 2, l4sum(ip, len)); }
    return len;
}

static void *rx(void *dev, const u8 *mac, const u8 *ip, u32 len, u32 type)
{
    void *s = dev_alloc_skb(len + 14 + 6);
    u8 *f = skb_put(s, 14 + len);
    memcpy(f + 6, mac, 6); f[12] = 8; f[13] = 0; memcpy(f + 14, ip, len);
    AT(s, SKB_MAC, u8 *) = f; AT(s, SKB_DATA, u8 *) = f + 14; AT(s, SKB_LEN, u32) -= 14;
    AT(s, SKB_FLAGS, u32) = type << 21; AT(s, SKB_PROTOCOL, u16) = 0x0800; AT(s, SKB_DEV, void *) = dev;
    return s;
}

static u8 *out;                                          /* the frame sent last */
/* Gives the packet to the kernel's entry. 1: sent on, 0: dropped, 2: for the AP. */
static int in_type(void *dev, const u8 *mac, const u8 *ip, u32 len, u32 type)
{
    void *s = rx(dev, mac, ip, len, type);
    int was = sents, was_alive = alive - 1;
    static void *last;
    passed = 0;
    if (last) { kfree_skb(last); last = 0; was_alive--; }
    kernel4.func(s, dev, &kernel4, dev);
    if (passed) { CHECK(passed == s && sents == was); kfree_skb(s); CHECK(alive == was_alive); return 2; }
    if (sents == was) { CHECK(alive == was_alive); return 0; }
    CHECK(sents == was + 1 && alive == was_alive + 1);
    last = sent[was & 7]; out = AT(last, SKB_DATA, u8 *);
    CHECK(AT(last, SKB_LEN, u32) == 14 + get16(out + 16) && AT(last, SKB_NET, u8 *) == out + 14 && !((unsigned long)(out + 14) & 3));
    CHECK(sum(out + 14, (out[14] & 15) * 4) == 0);
    return 1;
}
static int in(void *dev, const u8 *mac, const u8 *ip, u32 len) { return in_type(dev, mac, ip, len, 0); }

static void own(const u8 *ip, u32 len)                   /* the AP sends it itself */
{
    void *s = rx(dev_wan, hw_wan, ip, len, PKT_OUTGOING);
    AT(s, SKB_DATA, u8 *) -= 14; AT(s, SKB_LEN, u32) += 14;
    out_pack.func(s, dev_wan, &out_pack, dev_wan);
}

static void arp_answer(u32 ip, const u8 *mac, u32 to)
{
    u8 a[28] = { 0, 1, 8, 0, 6, 4, 0, 2 };
    void *s;
    memcpy(a + 8, mac, 6); put32(a + 14, ip); put32(a + 24, to);
    s = rx(dev_wan, mac, a, 28, 0);
    arp_pack.func(s, dev_wan, &arp_pack, dev_wan);
}

static int tell(struct gate_net a) { return AT(pde, PDE_WRITE, write_fn)(0, (char *)&a, sizeof a, 0); }

int main(void)
{
    static u8 a[4096], b[4096];
    char page[4096]; int eof;
    u32 len, i, port, port2;
    unsigned proofs = sizeof(gate_proof) / sizeof(gate_proof[0]);
    struct gate_net g = { WAN, 0xffffff00, GW, LAN, 0xffffff00, { 0, 0 } };

    setvbuf(stdout, 0, _IONBF, 0);
    for (i = 0; i < 2; i++) lists[i].next = lists[i].prev = &lists[i];
    strcpy((char *)dev_wan, "br0"); strcpy((char *)dev_lan, "br1");
    AT(dev_wan, DEV_ADDR, u8 *) = hw_wan; AT(dev_lan, DEV_ADDR, u8 *) = hw_lan;
    dev_add_pack(&kernel4); dev_add_pack(&kernel6);
    for (i = 0; i < proofs; i++) {                       /* without any one of the proofs it does not load */
        for (u32 k = 0; k < proofs; k++) code[k % 7] = 0, code[k] = 0;
        for (u32 k = 0; k < proofs; k++) if (gate_proof[k].word != gate_proof[i].word) code[k % gate_proof[k].within] = code[k % gate_proof[k].within] ? code[k % gate_proof[k].within] : gate_proof[k].word;
        CHECK(start_module() == -19);
    }
    memset(code, 0, sizeof code);
    {   /* each word early enough for its own limit: the shortest first */
        u32 at = 0;
        for (u32 lim = 1; lim < 256; lim++) for (u32 k = 0; k < proofs; k++) if (gate_proof[k].within == lim) code[at++] = gate_proof[k].word;
    }
    kernel4.func = k_ip6; CHECK(start_module() == -19); kernel4.func = k_ip;
    loud = 1;
    CHECK(AT(dev_wan, DEV_REFCNT, int) == 0 && AT(dev_lan, DEV_REFCNT, int) == 0);
    CHECK(start_module() == 0 && kernel4.func == ip4_in && kernel6.func == ip6_in && lists[0].next != &lists[0]);

    /* before it is told: br0 closed, nothing routed */
    len = make(a, 6, WEB, WAN, 5000, 22, 2, 0); CHECK(in(dev_wan, GWM, a, len) == 0);
    len = make(a, 17, C1, WEB, 5000, 53, 0, 10); CHECK(in(dev_lan, STA1, a, len) == 2);
    len = make(a, 17, GW, 0xffffffff, 67, 68, 0, 300); CHECK(in_type(dev_wan, GWM, a, len, 1) == 2);
    CHECK(tell(g) == sizeof g && arps == 1 && arp_for == GW);

    /* the gateway is asked for, and not more than once a second */
    len = make(a, 17, C1, WEB, 5000, 53, 0, 11); CHECK(in(dev_lan, STA1, a, len) == 0 && arps == 1);
    jiffies += 1100; CHECK(in(dev_lan, STA1, a, len) == 0 && arps == 2);
    arp_answer(GW, STA2, C1); CHECK(in(dev_lan, STA1, a, len) == 0);       /* not to the AP */
    arp_answer(0xc0a80163, GWM, WAN); CHECK(in(dev_lan, STA1, a, len) == 0); /* not asked for */
    arp_answer(GW, GWM, WAN);

    /* UDP out and back, odd length */
    CHECK(in(dev_lan, STA1, a, len) == 1);
    CHECK(!memcmp(out, GWM, 6) && !memcmp(out + 6, hw_wan, 6) && get16(out + 12) == 0x800 && get32(out + 26) == WAN && get32(out + 30) == WEB && out[22] == 63);
    port = get16(out + 34); CHECK(port >= PORT_FIRST && port < PORT_FIRST + PORTS && get16(out + 36) == 53 && l4sum(out + 14, len) == 0);
    CHECK(in(dev_lan, STA1, a, len) == 1 && get16(out + 34) == port);
    len = make(b, 17, WEB, WAN, 53, port, 0, 33); CHECK(in(dev_wan, GWM, b, len) == 1);
    CHECK(!memcmp(out, STA1, 6) && !memcmp(out + 6, hw_lan, 6) && get32(out + 26) == WEB && get32(out + 30) == C1 && get16(out + 36) == 5000 && l4sum(out + 14, len) == 0);
    /* another server, another port, another address, a broadcast MAC: not in */
    len = make(b, 17, WEB + 1, WAN, 53, port, 0, 33); CHECK(in(dev_wan, GWM, b, len) == 0);
    len = make(b, 17, WEB, WAN, 54, port, 0, 33); CHECK(in(dev_wan, GWM, b, len) == 0);
    len = make(b, 6, WEB, WAN, 53, port, 16, 33); CHECK(in(dev_wan, GWM, b, len) == 0);
    len = make(b, 17, WEB, LAN, 53, port, 0, 33); CHECK(in(dev_wan, GWM, b, len) == 0);
    len = make(b, 17, WEB, WAN, 53, port, 0, 33); CHECK(in_type(dev_wan, GWM, b, len, 1) == 0);
    /* no UDP checksum stays none */
    len = make(b, 17, WEB, WAN, 53, port, 0, 33); put16(b + 26, 0); CHECK(in(dev_wan, GWM, b, len) == 1 && get16(out + 40) == 0);

    /* two clients with the same port to the same server */
    len = make(a, 6, C1, WEB, 40000, 443, 2, 0); CHECK(in(dev_lan, STA1, a, len) == 1); port = get16(out + 34); CHECK(l4sum(out + 14, len) == 0);
    len = make(a, 6, C2, WEB, 40000, 443, 2, 0); CHECK(in(dev_lan, STA2, a, len) == 1); port2 = get16(out + 34); CHECK(port != port2);
    len = make(b, 6, WEB, WAN, 443, port, 18, 0); CHECK(in(dev_wan, GWM, b, len) == 1 && get32(out + 30) == C1 && !memcmp(out, STA1, 6) && l4sum(out + 14, len) == 0);
    len = make(b, 6, WEB, WAN, 443, port2, 18, 0); CHECK(in(dev_wan, GWM, b, len) == 1 && get32(out + 30) == C2 && !memcmp(out, STA2, 6));
    len = make(b, 6, WEB, WAN, 443, port2, 24, 1460); CHECK(in(dev_wan, GWM, b, len) == 1 && l4sum(out + 14, len) == 0 && !memcmp(out + 54, b + 40, 1460));
    /* answered: lasts an hour; not answered: a minute */
    jiffies += 3600u * HZ; arp_answer(GW, GWM, WAN); CHECK(in(dev_wan, GWM, b, len) == 1);
    /* closed by both: a minute */
    len = make(b, 6, WEB, WAN, 443, port2, 17, 0); CHECK(in(dev_wan, GWM, b, len) == 1);
    len = make(a, 6, C2, WEB, 40000, 443, 17, 0); jiffies += 1100; in(dev_lan, STA2, a, len); arp_answer(GW, GWM, WAN); CHECK(in(dev_lan, STA2, a, len) == 1 && get16(out + 34) == port2);
    len = make(b, 6, WEB, WAN, 443, port2, 16, 0); CHECK(in(dev_wan, GWM, b, len) == 1); jiffies += 61u * HZ; CHECK(in(dev_wan, GWM, b, len) == 0);

    /* ping, and an error about it and about TCP */
    len = make(a, 1, C1, WEB, 8, 900, 0, 57); jiffies += 1100; in(dev_lan, STA1, a, len); arp_answer(GW, GWM, WAN);
    CHECK(in(dev_lan, STA1, a, len) == 1); port = get16(out + 38); CHECK(out[34] == 8 && l4sum(out + 14, len) == 0);
    len = make(b, 1, WEB, WAN, 0, port, 0, 57); CHECK(in(dev_wan, GWM, b, len) == 1 && get16(out + 38) == 900 && get32(out + 30) == C1 && l4sum(out + 14, len) == 0);
    len = make(b, 1, WEB, WAN, 8, port, 0, 57); CHECK(in(dev_wan, GWM, b, len) == 0);
    len = make(a, 6, C1, WEB, 41000, 443, 2, 0); CHECK(in(dev_lan, STA1, a, len) == 1); port = get16(out + 34);
    len = make(b, 1, GW, WAN, 3, 0, 0, 28); memcpy(b + 28, out + 14, 28); b[21] = 4; put16(b + 26, 1400); put16(b + 22, 0); put16(b + 22, sum(b + 20, len - 20));
    CHECK(in(dev_wan, GWM, b, len) == 1 && get32(out + 30) == C1 && l4sum(out + 14, len) == 0);
    CHECK(get32(out + 42 + 12) == C1 && get16(out + 42 + 20) == 41000 && get32(out + 42 + 16) == WEB && sum(out + 42, 20) == 0 && get16(out + 40) == 1400);
    put16(b + 28 + 20, port + 1); CHECK(in(dev_wan, GWM, b, len) == 0);
    len = make(b, 1, GW, WAN, 5, 0, 0, 28); CHECK(in(dev_wan, GWM, b, len) == 0);           /* a redirect */

    /* fragments both ways */
    len = make(a, 17, C1, WEB, 6000, 7000, 0, 1400); put16(a + 6, 0x2000); put16(a + 10, 0); put16(a + 10, sum(a, 20)); CHECK(in(dev_lan, STA1, a, len) == 1); port = get16(out + 34);
    put16(a + 6, 178); put16(a + 10, 0); put16(a + 10, sum(a, 20)); CHECK(in(dev_lan, STA1, a, len) == 1 && get32(out + 26) == WAN && !memcmp(out + 34, a + 20, 200));
    len = make(b, 17, WEB, WAN, 7000, port, 0, 1400); put16(b + 6, 0x2000); put16(b + 10, 0); put16(b + 10, sum(b, 20)); CHECK(in(dev_wan, GWM, b, len) == 1);
    put16(b + 6, 178); put16(b + 10, 0); put16(b + 10, sum(b, 20)); CHECK(in(dev_wan, GWM, b, len) == 1 && get32(out + 30) == C1);
    put16(b + 4, 78); put16(b + 10, 0); put16(b + 10, sum(b, 20)); CHECK(in(dev_wan, GWM, b, len) == 0);

    /* what stays at the AP or goes nowhere */
    len = make(a, 17, C1, LAN, 5000, 53, 0, 10); CHECK(in(dev_lan, STA1, a, len) == 2);
    len = make(a, 17, C1, WAN, 5000, 53, 0, 10); CHECK(in(dev_lan, STA1, a, len) == 2);
    len = make(a, 17, 0, 0xffffffff, 68, 67, 0, 300); CHECK(in_type(dev_lan, STA1, a, len, 1) == 2);
    len = make(a, 17, C1, 0xefffffff, 68, 67, 0, 300); CHECK(in_type(dev_lan, STA1, a, len, 2) == 2);
    len = make(a, 17, 0x0a000001, WEB, 5000, 53, 0, 10); CHECK(in(dev_lan, STA1, a, len) == 0);         /* a foreign sender */
    len = make(a, 17, C1, 0xc0a801ff, 5000, 53, 0, 10); CHECK(in(dev_lan, STA1, a, len) == 0);          /* broadcast of br0's network */
    len = make(a, 17, C1, WEB, 5000, 53, 0, 10); a[8] = 1; CHECK(in(dev_lan, STA1, a, len) == 0);
    len = make(a, 17, C1, WEB, 5000, 53, 0, 10); put16(a + 2, len + 1); CHECK(in(dev_lan, STA1, a, len) == 2);  /* cut short: the kernel throws it away */
    CHECK(in(dev_wan, GWM, a, len) == 0); a[0] = 0x65; CHECK(in(dev_wan, GWM, a, len) == 0); CHECK(in(dev_wan, GWM, a, 5) == 0);
    /* a host on br0's network has its own MAC */
    len = make(a, 17, C1, 0xc0a80107, 5000, 53, 0, 10); CHECK(in(dev_lan, STA1, a, len) == 0 && arp_for == 0xc0a80107);
    arp_answer(0xc0a80107, STA2, WAN); CHECK(in(dev_lan, STA1, a, len) == 1 && !memcmp(out, STA2, 6));
    /* DNS by the AP: the first server, the same one for the same question, the other after four without an answer */
    g.dns[0] = 0x01010101; g.dns[1] = 0x09090909; CHECK(tell(g) == sizeof g); jiffies += 1100; arp_answer(GW, GWM, WAN);
    len = make(a, 17, C1, LAN, 5000, 53, 0, 11); CHECK(in(dev_lan, STA1, a, len) == 1 && get32(out + 30) == 0x01010101 && get32(out + 26) == WAN && l4sum(out + 14, len) == 0); port = get16(out + 34);
    len = make(b, 17, 0x01010101, WAN, 53, port, 0, 40); CHECK(in(dev_wan, GWM, b, len) == 1 && get32(out + 26) == LAN && get16(out + 34) == 53 && get32(out + 30) == C1 && get16(out + 36) == 5000 && l4sum(out + 14, len) == 0);
    len = make(a, 6, C1, LAN, 5001, 53, 2, 0); CHECK(in(dev_lan, STA1, a, len) == 1 && get32(out + 30) == 0x01010101 && l4sum(out + 14, len) == 0);
    for (i = 0; i < 4; i++) { len = make(a, 17, C1, LAN, 5010 + i, 53, 0, 11); CHECK(in(dev_lan, STA1, a, len) == 1 && get32(out + 30) == (i < 3 ? 0x01010101u : 0x09090909u)); port = get16(out + 34); }
    CHECK(in(dev_lan, STA1, a, len) == 1 && get32(out + 30) == 0x09090909 && get16(out + 34) == port);
    memcpy(a, out + 14, 28); len = make(b, 1, GW, WAN, 3, 0, 0, 28); memcpy(b + 28, a, 28); put16(b + 22, 0); put16(b + 22, sum(b + 20, len - 20));
    CHECK(in(dev_wan, GWM, b, len) == 1 && get32(out + 42 + 16) == LAN && get32(out + 42 + 12) == C1 && get16(out + 42 + 20) == 5013 && l4sum(out + 14, len) == 0);
    len = make(a, 17, C1, LAN, 5000, 80, 0, 11); CHECK(in(dev_lan, STA1, a, len) == 2);
    /* GRE without ports: one client */
    len = make(a, 47, C1, WEB, 0, 0, 0, 40); CHECK(in(dev_lan, STA1, a, len) == 1 && get32(out + 26) == WAN);
    len = make(b, 47, WEB, WAN, 0, 0, 0, 40); CHECK(in(dev_wan, GWM, b, len) == 1 && get32(out + 30) == C1);
    len = make(a, 47, C2, WEB, 0, 0, 0, 40); CHECK(in(dev_lan, STA2, a, len) == 0);

    /* the AP's own */
    len = make(b, 6, WEB, WAN, 443, 33000, 18, 0); CHECK(in(dev_wan, GWM, b, len) == 0);
    len = make(a, 6, WAN, WEB, 33000, 443, 2, 0); own(a, len); CHECK(in(dev_wan, GWM, b, len) == 2);
    len = make(b, 6, WEB, WAN, 443, 33000, 2, 0); CHECK(in(dev_wan, GWM, b, len) == 2);                /* the same ports: the kernel's matter */
    len = make(b, 6, WEB, WAN, 444, 33000, 2, 0); CHECK(in(dev_wan, GWM, b, len) == 0);
    len = make(a, 6, WAN, WEB, 22, 5555, 4, 0); own(a, len); len = make(b, 6, WEB, WAN, 5555, 22, 2, 0); CHECK(in(dev_wan, GWM, b, len) == 0);  /* a refusal opens nothing */
    len = make(a, 1, WAN, WEB, 0, 44, 0, 10); own(a, len); len = make(b, 1, WEB, WAN, 0, 44, 0, 10); CHECK(in(dev_wan, GWM, b, len) == 0);
    len = make(a, 1, WAN, WEB, 8, 45, 0, 10); own(a, len); len = make(b, 1, WEB, WAN, 0, 45, 0, 10); CHECK(in(dev_wan, GWM, b, len) == 2);
    len = make(a, 17, WAN, GW, 12222, 12223, 0, 10); own(a, len); len = make(b, 17, GW, WAN, 12223, 12222, 0, 900); CHECK(in(dev_wan, GWM, b, len) == 2);
    len = make(b, 1, GW, WAN, 3, 0, 0, 28); len = make(b, 1, GW, WAN, 3, 0, 0, 28); make(b + 28, 17, WAN, GW, 12222, 12223, 0, 0); CHECK(in(dev_wan, GWM, b, len) == 2);

    /* IPv6 */
    memset(a, 0, 100); a[0] = 0x60; a[6] = 58; a[40] = 135;
    passed = 0; void *s = rx(dev_wan, GWM, a, 64, 0); kernel6.func(s, dev_wan, &kernel6, dev_wan); CHECK(passed == s); kfree_skb(s);
    a[40] = 128; i = pass6; s = rx(dev_wan, GWM, a, 64, 0); kernel6.func(s, dev_wan, &kernel6, dev_wan); CHECK(pass6 == (int)i);
    s = rx(dev_lan, STA1, a, 64, 0); kernel6.func(s, dev_lan, &kernel6, dev_lan); CHECK(pass6 == (int)i + 1); kfree_skb(s);
    a[6] = 6; s = rx(dev_wan, GWM, a, 64, 0); kernel6.func(s, dev_wan, &kernel6, dev_wan); CHECK(pass6 == (int)i + 1);

    /* full: 20000 new ones, the answered one that is in use stays; every chain is sound */
    len = make(a, 6, C1, WEB, 42000, 443, 2, 0); CHECK(in(dev_lan, STA1, a, len) == 1); port = get16(out + 34);
    for (i = 0; i < 20000; i++) {
        if (!(i & 63)) { len = make(b, 6, WEB, WAN, 443, port, 16, 10); CHECK(in(dev_wan, GWM, b, len) == 1); }
        len = make(a, 17, C2, WEB + (i >> 8), 1000 + i, 53, 0, 5); CHECK(in(dev_lan, STA2, a, len) == 1);
        if (!(i & 255)) jiffies += 100;
        if (!(i & 1023)) arp_answer(GW, GWM, WAN);
    }
    {   u32 used = 0, ch = 0, co = 0;
        for (i = 1; i < CONNS; i++) used += conns[i].proto != 0;
        for (i = 0; i < HEADS; i++) { for (u32 k = ins[i]; k; k = conns[k].next_in) { ch++; CHECK(conns[k].proto && ch <= CONNS); } for (u32 k = outs[i]; k; k = conns[k].next_out) co++; }
        CHECK(used == ch && co <= ch && used == CONNS - 1);
    }
    CHECK(AT(pde, PDE_READ, read_fn)(page, 0, 0, 4096, &eof, 0) > 20 && eof && !strncmp(page, "routes\n", 7));
    fputs(page, stdout);
    /* another address: the clients' connections end */
    g.wan++; tell(g); len = make(b, 6, WEB, WAN, 443, port, 16, 10); CHECK(in(dev_wan, GWM, b, len) == 0);
    /* nothing but rubbish */
    srand(3);
    for (i = 0; i < 300000; i++) {
        u32 k, l = rand() % 90;
        void *d = i & 1 ? dev_wan : dev_lan;
        make(a, i % 5 == 0 ? 6 : i % 5 == 1 ? 1 : 17, i & 1 ? WEB : C1, i & 1 ? WAN + 1 : WEB, rand(), rand(), rand(), 60);
        if (i % 7 == 0) memcpy(a + 28, b, 40);
        for (k = rand() % 5; k; k--) a[rand() % 60] = rand();
        if (i % 11 == 0) put32(a + 16, LAN), put16(a + 22, 53);
        s = rx(d, STA1, a, l, 0); passed = 0; k = sents; kernel4.func(s, d, &kernel4, d);
        if (passed) kfree_skb(s);
        if ((u32)sents != k) kfree_skb(sent[k & 7]);
        own(a, l < 20 ? 20 : l);
    }
    stop_module();
    CHECK(kernel4.func == k_ip && kernel6.func == k_ip6 && !AT(dev_wan, DEV_REFCNT, int) && !AT(dev_lan, DEV_REFCNT, int) && lists[1].next == &lists[1]);
    printf("%s, %d checks\n", failed ? "FAILED" : "ok", count_ok);
    return failed;
}
