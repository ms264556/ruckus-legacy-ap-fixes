/* SPDX-License-Identifier: GPL-2.0-only */
/* test_mod.c - runs rmc_dpi_mod.c against a stand-in for the kernel; 32-bit, so built for MIPS and run by qemu-mips (run.sh). */
#define DPI_TEST
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define printk quiet
#define init_module start_module
#define cleanup_module stop_module
#include "../../src/dpi/rmc_dpi_mod.c"

volatile unsigned long jiffies = 5000;
char init_net[4];
static int failed, alive, devs, frees;
static u32 code[256];
static u8 dev_lo[0x300] __attribute__((aligned(4))), dev_w32[0x300] __attribute__((aligned(4))), dev_w33[0x300] __attribute__((aligned(4))), dev_eth[0x300] __attribute__((aligned(4)));
static u8 pde[0x80] __attribute__((aligned(4)));
static void *queue[64];
static int queued;
frame_fn br_handle_frame_hook;

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failed = 1; } } while (0)

int quiet(const char *f, ...) { (void)f; return 0; }
unsigned long kallsyms_lookup_name(const char *n) { (void)n; return (unsigned long)code; }
void local_bh_disable(void) {}
void local_bh_enable(void) {}
void synchronize_net(void) {}
static void *new_skb(void *dev, const u8 *frame, u32 len, u16 room)
{
    u8 *s = calloc(1, 0x100), *b = calloc(1, 2400);

    (void)room;
    alive++;
    if (len) memcpy(b + 64, frame, len);
    AT(s, SKB_DEV, void *) = dev;
    AT(s, SKB_MAC, u8 *) = b + 64;
    AT(s, SKB_DATA, u8 *) = b + 64 + (len ? 14 : 0);
    AT(s, SKB_LEN, u32) = len ? len - 14 : 0;
    AT(s, SKB_USERS, int) = 1;
    AT(s, 0xf0, u8 *) = b;
    if (len) memcpy(s + SKB_PROTOCOL, frame + 12, 2);
    return s;
}
void *dev_alloc_skb(unsigned int n) { (void)n; return new_skb(0, 0, 0, 0); }
unsigned char *skb_put(void *s, unsigned int n) { u8 *t = AT(s, SKB_DATA, u8 *) + AT(s, SKB_LEN, u32); AT(s, SKB_LEN, u32) += n; return t; }
u16 eth_type_trans(void *s, void *dev) { AT(s, SKB_DEV, void *) = dev; AT(s, SKB_MAC, u8 *) = AT(s, SKB_DATA, u8 *); AT(s, SKB_DATA, u8 *) += 14; AT(s, SKB_LEN, u32) -= 14; return DPI_ETHERTYPE; }
int netif_rx(void *s) { queue[queued++] = s; return 0; }
void kfree_skb(void *s) { alive--; frees++; free(AT(s, 0xf0, void *)); free(s); }
int skb_copy_bits(const void *s, int o, void *to, int n) { memcpy(to, AT(s, SKB_DATA, u8 *) + o, n); return 0; }
int pskb_expand_head(void *s, int h, int t, unsigned int g)
{
    u8 *b = AT(s, 0xf0, u8 *), *n = malloc(2400);

    (void)h; (void)t; (void)g;
    memcpy(n, b, 2400);
    AT(s, SKB_DATA, u8 *) += n - b;
    AT(s, SKB_MAC, u8 *) += n - b;
    AT(s, 0xf0, u8 *) = n;
    memset(b, 0xee, 2400);
    free(b);
    return 0;
}
void *dev_get_by_name(void *net, const char *n)
{
    u8 *all[] = { dev_lo, dev_w32, dev_w33, dev_eth };
    (void)net;
    for (int i = 0; i < 4; i++)
        if (!strcmp((char *)all[i], n)) { AT(all[i], DEV_REFCNT, int)++; devs++; return all[i]; }
    return 0;
}
void *create_proc_entry(const char *n, u16 m, void *p) { (void)n; (void)m; (void)p; return pde; }
void remove_proc_entry(const char *n, void *p) { (void)n; (void)p; }

static void *passed;
static void *bridge(void *port, void *skb) { (void)port; passed = skb; return 0; }

static const u8 GW[6] = { 2, 0, 0, 0, 0, 1 }, STA[6] = { 2, 0, 0, 0, 0, 9 };

static u32 ip4(u8 *f, const u8 *dst, const u8 *src, u8 proto, u32 sip, u32 dip, u16 sp, u16 dp, const void *pl, u32 n, int vlan)
{
    u32 l2 = vlan ? 18 : 14, l4 = proto == 6 ? 20 : 8, t = 20 + l4 + n, sum = 0;
    u8 *i = f + l2;

    memset(f, 0, 100);
    memcpy(f, dst, 6); memcpy(f + 6, src, 6);
    if (vlan) { f[12] = 0x81; f[15] = vlan; }
    f[l2 - 2] = 8; f[l2 - 1] = 0;
    i[0] = 0x45; i[2] = t >> 8; i[3] = t; i[8] = 64; i[9] = proto;
    for (int k = 0; k < 4; k++) { i[12 + k] = sip >> (24 - 8 * k); i[16 + k] = dip >> (24 - 8 * k); }
    for (int k = 0; k < 20; k += 2) sum += i[k] << 8 | i[k + 1];
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    sum = ~sum; i[10] = sum >> 8; i[11] = sum;
    i[20] = sp >> 8; i[21] = sp; i[22] = dp >> 8; i[23] = dp;
    if (proto == 6) i[32] = 0x50;
    memcpy(i + 20 + l4, pl, n);
    return l2 + t;
}

static int header_ok(const u8 *i)
{
    u32 sum = 0;
    for (int k = 0; k < 20; k += 2) sum += i[k] << 8 | i[k + 1];
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return sum == 0xffff;
}

/* A frame through the hook; the skb when the bridge got it. */
static void *in(void *dev, const u8 *f, u32 n)
{
    void *s = new_skb(dev, f, n, 0);
    passed = 0;
    br_handle_frame_hook(0, s);
    if (passed && passed != s) CHECK(!"another skb");
    return passed;
}
static void cmd(u32 op, u32 id, u32 arg, const struct dpi_key *k)
{
    struct dpi_cmd c = { op, id, arg, { { 0 }, 0, 0, { 0 }, { 0 }, 0, 0 } };
    if (k) c.key = *k;
    CHECK(proc_write(0, (char *)&c, sizeof c, 0) == sizeof c);
}
static int flows_now(struct dpi_flow *f)
{
    char *start; int eof = 0, n, all = 0; static char page[3072];
    while ((n = proc_read(page, &start, 0, sizeof page, &eof, 0)) > 0) { memcpy(f + all, page, n); all += n / sizeof *f; CHECK(eof == 1 && start == (char *)1); }
    return all;
}
static struct dpi_msg *msg(int i) { return (struct dpi_msg *)AT(queue[i], SKB_DATA, u8 *); }
static u32 id_of(int i) { u32 v; memcpy(&v, (u8 *)msg(i) + 4, 4); return v; }
static void drain(void) { while (queued) kfree_skb(queue[--queued]); }

int main(void)
{
    u8 f[2000], hello[600] = { 0x16, 3, 1, 2, 0, 1 };
    struct dpi_flow fl[1200];
    void *s;
    u32 n;
    int i;

    strcpy((char *)dev_lo, "lo"); strcpy((char *)dev_w32, "wlan32"); strcpy((char *)dev_w33, "wlan33"); strcpy((char *)dev_eth, "eth0");
    CHECK(init_module() == -19);
    for (i = 0; i < 10; i++) code[i % 7] = dpi_proof[i].word;     /* some hold twice */
    for (i = 0; i < 10; i++) code[i] = dpi_proof[i].word | 5u << 21 | 3u << 16;
    CHECK(init_module() == -19);                                  /* no bridge */
    br_handle_frame_hook = bridge;
    /* each proof within its reach: put every word at the front */
    CHECK(init_module() == -19 || br_handle_frame_hook == frame);
    if (br_handle_frame_hook != frame) {
        static const int order[] = { 0, 9, 7, 2, 5, 6, 1, 8, 3, 4 };
        for (i = 0; i < 10; i++) code[i] = dpi_proof[order[i]].word | 4u << 21;
        CHECK(init_module() == 0);
    }
    CHECK(br_handle_frame_hook == frame && AT(pde, PDE_READ, void *) == (void *)proc_read);

    /* nothing asked for: everything passes, nothing is said */
    n = ip4(f, GW, STA, 17, 0x0a000009, 0x0a000001, 5000, 53, "q", 1, 0);
    s = in(dev_w32, f, n); CHECK(s && !queued); kfree_skb(s);

    /* a question on a blocking network is held, and goes on once */
    cmd(DPI_NET, 32, DPI_BLOCK, 0);
    CHECK(!in(dev_w32, f, n) && queued == 1 && waiting == 1);
    CHECK(msg(0)->kind == DPI_ASK && msg(0)->dir == DPI_UP && msg(0)->wlan == 32 && msg(0)->l2 == 14);
    CHECK(AT(queue[0], SKB_LEN, u32) == sizeof(struct dpi_msg) + n && !memcmp(msg(0) + 1, f, n) && AT(queue[0], SKB_DEV, void *) == dev_lo);
    cmd(DPI_VERDICT, id_of(0) + 7, 1, 0); CHECK(queued == 1);
    cmd(DPI_VERDICT, id_of(0), 1, 0); CHECK(queued == 2 && waiting == 1);
    s = queue[1]; passed = 0; br_handle_frame_hook(0, s); CHECK(passed == s && !waiting); kfree_skb(s); queued = 1; drain();
    CHECK(AT(dev_w32, DEV_REFCNT, int) == 0 && AT(dev_lo, DEV_REFCNT, int) >= 1);
    /* refused: gone */
    CHECK(!in(dev_w32, f, n)); i = alive; cmd(DPI_VERDICT, id_of(0), 0, 0); CHECK(alive == i - 1 && !waiting && queued == 1); drain();
    /* no answer: goes on after DPI_HOLD_MS, at the next frame of anything */
    CHECK(!in(dev_w32, f, n)); drain(); jiffies += DPI_HOLD_MS - 1;
    s = in(dev_eth, f, n); CHECK(s && !queued); kfree_skb(s); jiffies += 1;
    s = in(dev_eth, f, n); CHECK(s && queued == 1); kfree_skb(s);
    s = queue[0]; queued = 0; br_handle_frame_hook(0, s); CHECK(passed == s && !waiting); kfree_skb(s);
    /* its interface went meanwhile */
    CHECK(!in(dev_w32, f, n)); i = id_of(0); drain(); dev_w32[0] = 'x'; { int a = alive; cmd(DPI_VERDICT, i, 1, 0); CHECK(alive == a - 1 && !queued && !waiting); } dev_w32[0] = 'w';
    /* a program that never answers holds nothing up for long */
    for (i = 0; i < 40; i++) {
        s = in(dev_w32, f, n);
        if (s) { kfree_skb(s); }
        jiffies += DPI_HOLD_MS;
        while (queued) { void *q = queue[--queued]; if (AT(q, SKB_DEV, void *) == dev_w32) br_handle_frame_hook(0, q); kfree_skb(q); }
    }
    s = in(dev_w32, f, n); CHECK(s && !queued && !waiting); kfree_skb(s);
    /* one that missed the questions and reads the flows is asked again */
    flows_now(fl);
    CHECK(!in(dev_w32, f, n)); cmd(DPI_VERDICT, id_of(0), 0, 0); drain();
    /* more questions than places: the rest pass */
    for (i = 0; i < DPI_HELD; i++) CHECK(!in(dev_w32, f, n));
    s = in(dev_w32, f, n); CHECK(s != 0); kfree_skb(s);
    for (i = 0; i < DPI_HELD; i++) cmd(DPI_VERDICT, id_of(i), 0, 0);
    CHECK(!waiting); drain();

    /* other networks are left alone; tagged frames are read; HTTP/3 is dropped */
    s = in(dev_w33, f, n); CHECK(s && !queued); kfree_skb(s);
    n = ip4(f, GW, STA, 17, 0x0a000009, 0x0a000001, 5000, 53, "q", 1, 96);
    CHECK(!in(dev_w32, f, n) && msg(0)->l2 == 18 && !memcmp(msg(0) + 1, f, n)); cmd(DPI_VERDICT, id_of(0), 0, 0); drain();
    n = ip4(f, GW, STA, 17, 0x0a000009, 0x08080808, 5000, 443, hello, 600, 0);
    i = alive; CHECK(!in(dev_w32, f, n) && alive == i && !queued);
    n = ip4(f, GW, STA, 6, 0x0a000009, 0x08080808, 5000, 443, hello, 600, 0);
    CHECK(!in(dev_w32, f, n) && queued == 1); cmd(DPI_VERDICT, id_of(0), 0, 0); drain();
    n = ip4(f, GW, STA, 6, 0x0a000009, 0x08080808, 5000, 443, "0123456789abcdefghij", 20, 0);
    s = in(dev_w32, f, n); CHECK(s && !queued); kfree_skb(s);
    n = ip4(f, GW, STA, 6, 0x0a000009, 0x08080808, 5000, 80, "GET / HTTP/1.1\r\nHost: a\r\n", 25, 0);
    CHECK(!in(dev_w32, f, n) && queued == 1); cmd(DPI_VERDICT, id_of(0), 0, 0); drain();

    /* a ClientHello of three segments: each is asked about, also once more, but not what follows it or is another connection's */
    {
        static const struct { u32 seq, n; u16 port; int asked; } part[] = {
            { 0xffffff00, 600, 5000, 1 }, { 0xffffff00 + 600, 900, 5000, 1 }, { 0xffffff00 + 1500, 5, 5000, 1 }, { 0xffffff00 + 600, 900, 5000, 1 },
            { 0xffffff00 + 1505, 700, 5000, 0 }, { 0xffffff00 + 600, 900, 5001, 0 }, { 0xffffff00 - 100, 90, 5000, 0 } };
        static u8 b[1000];
        u32 k;

        hello[3] = 5; hello[4] = 220;                             /* 1505 bytes */
        for (k = 0; k < sizeof part / sizeof *part; k++) {
            n = ip4(f, GW, STA, 6, 0x0a000009, 0x08080808, part[k].port, 443, k ? b : hello, part[k].n, 0);
            f[38] = part[k].seq >> 24; f[39] = part[k].seq >> 16; f[40] = part[k].seq >> 8; f[41] = part[k].seq;
            s = in(dev_w32, f, n);
            CHECK(!s == part[k].asked && queued == part[k].asked);
            if (s) kfree_skb(s); else cmd(DPI_VERDICT, id_of(0), 0, 0);
            drain();
        }
        /* the next connection of the same port has all in one */
        hello[3] = 2; hello[4] = 0;
        n = ip4(f, GW, STA, 6, 0x0a000009, 0x08080808, 5000, 443, hello, 600, 0);
        CHECK(!in(dev_w32, f, n) && !hello_of(&(struct packet){ .sport = { 19, 136 }, .k.port = { 1, 187 } })); cmd(DPI_VERDICT, id_of(0), 0, 0); drain();
        for (i = 0; i < HELLOS; i++) CHECK(!hellos[i].left);
    }

    /* counting: up makes the flow, down adds to it, the reader takes it away */
    cmd(DPI_NET, 32, DPI_COUNT, 0);
    CHECK(flows_now(fl) == 0);
    n = ip4(f, STA, GW, 6, 0x08080808, 0x0a000009, 443, 5000, hello, 500, 0);
    s = in(dev_eth, f, n); CHECK(s && flows_now(fl) == 0); kfree_skb(s);
    n = ip4(f, GW, STA, 6, 0x0a000009, 0x08080808, 5000, 443, hello, 600, 0);
    s = in(dev_w32, f, n); CHECK(s && queued == 1 && msg(0)->kind == DPI_TELL && msg(0)->dir == DPI_UP); kfree_skb(s); drain();
    n = ip4(f, STA, GW, 6, 0x08080808, 0x0a000009, 443, 5000, hello, 500, 0);
    s = in(dev_eth, f, n); CHECK(s && !queued); kfree_skb(s);
    CHECK(flows_now(fl) == 1 && fl[0].up == 640 && fl[0].down == 540 && fl[0].key.wlan == 32 && fl[0].key.proto == 6 && !memcmp(fl[0].key.mac, STA, 6));
    CHECK(!memcmp(fl[0].key.ip, "\0\0\0\0\0\0\0\0\0\0\xff\xff\x08\x08\x08\x08", 16) && fl[0].key.port[0] == 1 && fl[0].key.port[1] == 443 - 256);
    CHECK(flows_now(fl) == 0);

    /* a class: both ways, checksum right, other flows not */
    fl[0].key.tos = 0xb8; cmd(DPI_CLASS, 0, 0, &fl[0].key);
    s = in(dev_eth, f, n); CHECK(s && AT(s, SKB_DATA, u8 *)[1] == 0xb8 && header_ok(AT(s, SKB_DATA, u8 *))); kfree_skb(s);
    f[15] = 3; f[24] = f[25] = 0; { u32 c = 0; for (i = 0; i < 20; i += 2) c += f[14 + i] << 8 | f[15 + i]; c = (c & 0xffff) + (c >> 16); c = ~c; f[24] = c >> 8; f[25] = c; }
    s = in(dev_eth, f, n); CHECK(s && AT(s, SKB_DATA, u8 *)[1] == 0xbb && header_ok(AT(s, SKB_DATA, u8 *))); kfree_skb(s);
    n = ip4(f, GW, STA, 6, 0x0a000009, 0x08080808, 5000, 443, hello, 600, 0);
    s = in(dev_w32, f, n); CHECK(s && AT(s, SKB_DATA, u8 *)[1] == 0xb8 && queued == 1 && !memcmp((u8 *)(msg(0) + 1) + 54, hello, 600)); kfree_skb(s); drain();
    n = ip4(f, GW, STA, 6, 0x0a000009, 0x08080809, 5000, 443, "0123456789abcdefghij", 20, 0);
    s = in(dev_w32, f, n); CHECK(s && AT(s, SKB_DATA, u8 *)[1] == 0); kfree_skb(s);

    /* a DNS answer is told, one nobody asked for is not */
    n = ip4(f, STA, GW, 17, 0x0a000001, 0x0a000009, 53, 5000, "a", 1, 0);
    s = in(dev_eth, f, n); CHECK(s && !queued); kfree_skb(s);
    n = ip4(f, GW, STA, 17, 0x0a000009, 0x0a000001, 5000, 53, "q", 1, 0);
    s = in(dev_w32, f, n); CHECK(s && !queued); kfree_skb(s);
    n = ip4(f, STA, GW, 17, 0x0a000001, 0x0a000009, 53, 5000, "a", 1, 0);
    s = in(dev_eth, f, n); CHECK(s && queued == 1 && msg(0)->dir == DPI_DOWN); kfree_skb(s); drain();

    /* many flows: the table holds, the oldest go */
    flows_now(fl);
    for (i = 0; i < 5000; i++) {
        n = ip4(f, GW, STA, 17, 0x0a000009, 0x01000000 + i * 7919, 5000, 9000, "x", 1, 0);
        s = in(dev_w32, f, n); CHECK(s != 0); kfree_skb(s); jiffies++;
    }
    i = flows_now(fl); printf("flows kept of 5000: %d\n", i); CHECK(i > 900 && i <= FLOWS);

    /* IPv6 */
    memset(f, 0, 200); memcpy(f, GW, 6); memcpy(f + 6, STA, 6); f[12] = 0x86; f[13] = 0xdd; f[14] = 0x60; f[19] = 20; f[20] = 17; f[22] = 0x20; f[53] = 5; f[54] = 1; f[56] = 35;
    s = in(dev_w32, f, 74); CHECK(s && flows_now(fl) == 1 && fl[0].up == 60 && fl[0].key.ip[15] == 5); kfree_skb(s);
    fl[0].key.tos = 0xb8; cmd(DPI_CLASS, 0, 0, &fl[0].key);
    s = in(dev_w32, f, 74); CHECK(s && AT(s, SKB_DATA, u8 *)[0] == 0x6b && AT(s, SKB_DATA, u8 *)[1] == 0x80); kfree_skb(s);
    /* cut short, broken */
    for (i = 14; i < 74; i++) { s = in(dev_w32, f, i); CHECK(s != 0); kfree_skb(s); }

    /* what a router or a DHCP server sends, from a client: dropped where the network says so, to everyone too, the rest passes */
    {
        static const u8 all[6] = { 0x33, 0x33, 0, 0, 0, 1 };
        u8 ra[86] = { 0 }, d6[70] = { 0 };

        cmd(DPI_NET, 32, 0, 0); cmd(DPI_NET, 33, DPI_GUARD, 0);
        memcpy(ra, all, 6); memcpy(ra + 6, STA, 6); ra[12] = 0x86; ra[13] = 0xdd; ra[14] = 0x60;
        memcpy(d6, ra, 15);
        ra[19] = 32; ra[20] = 58; ra[54] = 134;
        d6[19] = 16; d6[20] = 17; d6[54] = 2; d6[55] = 0x23; d6[56] = 2; d6[57] = 0x22;      /* 547 to 546 */
        i = alive;
        CHECK(!in(dev_w33, ra, 86) && !in(dev_w33, d6, 70) && alive == i);
        s = in(dev_w32, ra, 86); CHECK(s != 0); kfree_skb(s);
        s = in(dev_eth, ra, 86); CHECK(s != 0); kfree_skb(s);
        s = in(dev_eth, d6, 70); CHECK(s != 0); kfree_skb(s);
        ra[54] = 133; s = in(dev_w33, ra, 86); CHECK(s != 0); kfree_skb(s);                  /* a solicitation */
        ra[20] = 0; ra[54] = 58; ra[62] = 134; CHECK(!in(dev_w33, ra, 86));                  /* behind an extension header */
        d6[55] = 0x22; d6[57] = 0x23; s = in(dev_w33, d6, 70); CHECK(s != 0); kfree_skb(s);  /* its own question */
        for (i = 14; i < 58; i++) { s = in(dev_w33, ra, i); CHECK(s != 0); kfree_skb(s); }
        n = ip4(f, all, STA, 17, 0x0a000009, 0xffffffff, 67, 68, "x", 1, 0); CHECK(!in(dev_w33, f, n));
        n = ip4(f, all, STA, 17, 0x0a000009, 0xffffffff, 67, 68, "x", 1, 5); CHECK(!in(dev_w33, f, n));
        n = ip4(f, all, STA, 17, 0, 0xffffffff, 68, 67, "x", 1, 0); s = in(dev_w33, f, n); CHECK(s != 0); kfree_skb(s);
        flows_now(fl); CHECK(!flows_now(fl) && !queued);
        cmd(DPI_NET, 33, 0, 0);
    }

    /* the program died: after DPI_GONE HTTP/3 and questions pass, and are dropped and asked about again once it is back */
    cmd(DPI_NET, 32, DPI_BLOCK, 0);
    n = ip4(f, GW, STA, 17, 0x0a000009, 0x08080808, 5000, 443, hello, 600, 0);
    jiffies += DPI_GONE; CHECK(!in(dev_w32, f, n)); jiffies++;
    s = in(dev_w32, f, n); CHECK(s && !queued && !any); kfree_skb(s);
    n = ip4(f, GW, STA, 17, 0x0a000009, 0x0a000001, 5000, 53, "q", 1, 0);
    s = in(dev_w32, f, n); CHECK(s && !queued && !waiting); kfree_skb(s);
    flows_now(fl);
    CHECK(!in(dev_w32, f, n)); drain();
    cleanup_module();
    CHECK(br_handle_frame_hook == bridge && alive == 0);
    puts(failed ? "FAILED" : "ok");
    return failed;
}
