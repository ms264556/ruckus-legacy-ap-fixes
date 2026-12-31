/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * rxrate.c - the receive rate of each station, on 2.6.32.24 APs: MIPS with firmware 10.1.2 and PowerPC with 10.3.1.
 *
 * The drivers have no command that tells it. They offer every received frame to listeners of their own, and this module
 * is one; it changes no code and no frame:
 *   ath radios      g_pktlog_funcs, exported by the ath driver for a packet log. Taken only while it is empty.
 *                   (10.1.2 MIPS: both radios, ath_dual.ko; 10.3.1 PowerPC: 2.4 GHz, ath_pci.ko.)
 *   offload radio   10.3.1 PowerPC, 5 GHz: wdi_event_sub(pdev, listener, event 258), one call per received MPDU.
 * Of an aggregate only the last frame is counted: the channel width and guard interval of a receive status hold on that
 * one only (seen on MIPS, where the others give noise).
 *
 * Read /sys/module/rmc_rxrate/parameters/rates: one line per station heard, "<mac> <kbit/s> <frames> <age in jiffies>".
 * The rate is the median of the last 15 data frames. Build: scripts/build-rxrate.sh; test: tests/rxrate/run.sh.
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

struct kernel_param {
    const char *name;
    u16 perm;
    u16 flags;
    int (*set)(const char *val, struct kernel_param *kp);
    int (*get)(char *buffer, struct kernel_param *kp);
    union { void *arg; } u;
};

struct net;
extern struct net init_net;
extern void *__dev_get_by_name(struct net *net, const char *name);
extern int printk(const char *fmt, ...);
extern int sprintf(char *buf, const char *fmt, ...);
extern void msleep(unsigned int ms);
#ifdef __powerpc__
extern unsigned long kallsyms_lookup_name(const char *name);
#else
extern void *__symbol_get(const char *symbol);
extern void __symbol_put(const char *symbol);
#endif
extern volatile unsigned long jiffies;

#define RD32(p, off) (*(volatile u32 *)((const u8 *)(p) + (off)))
#define RD16(p, off) (*(volatile u16 *)((const u8 *)(p) + (off)))
#define IS_KERNEL(v) ((u32)(v) >= 0xc0000000u && !((u32)(v) & 3))

/* ---- the stations -------------------------------------------------------- */

#define STATIONS 128
#define RECENT 15

static struct station {
    u32 used;
    u8 mac[6];
    u32 seen, frames;
    u32 kbps[RECENT];
} stations[STATIONS];

static int same(const u8 *a, const u8 *b)
{
    int i;
    for (i = 0; i < 6; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}

static void heard(const u8 *hdr, u32 kbps)
{
    const u8 *mac = hdr + 10;
    struct station *s = 0, *oldest = &stations[0];
    int i;

    /* data with a body, from a station: no management, control or null frames, no broadcast sender */
    if ((hdr[0] & 0x4c) != 0x08 || (hdr[1] & 3) != 1 || (mac[0] & 1) || !kbps) return;
    for (i = 0; i < STATIONS; i++) {
        if (!stations[i].used) break;
        if (same(stations[i].mac, mac)) { s = &stations[i]; break; }
        if ((int)(stations[i].seen - oldest->seen) < 0) oldest = &stations[i];
    }
    if (!s) {
        s = i < STATIONS ? &stations[i] : oldest;
        if (i < STATIONS && !__sync_bool_compare_and_swap(&s->used, 0, 1)) return;
        s->frames = 0;
        for (i = 0; i < 6; i++) s->mac[i] = mac[i];
    }
    s->kbps[s->frames % RECENT] = kbps;
    s->frames++;
    s->seen = (u32)jiffies;
}

/* ---- rates --------------------------------------------------------------- */

static u32 symbol_rate(u32 width, u32 nss, u32 mcs, u32 sgi)
{
    static const u16 carriers[3] = { 52, 108, 234 };
    static const u8 sixths[10] = { 3, 6, 9, 12, 18, 24, 27, 30, 36, 40 };
    u32 k;
    if (width > 2 || mcs > 9 || !nss || nss > 4) return 0;
    k = carriers[width] * sixths[mcs] * nss * 125 / 3;
    return sgi ? k / 9 * 10 : k;
}

static u32 legacy_rate(u32 code)
{
    static const u16 ofdm[8] = { 480, 240, 120, 60, 540, 360, 180, 90 };
    static const u16 cck[4] = { 110, 55, 20, 10 };
    if (code >= 0x18 && code <= 0x1f) return cck[code & 3] * 100;
    return code >= 8 && code < 0x10 ? ofdm[code - 8] * 100 : 0;
}

/* ---- ath radios ---------------------------------------------------------- */

struct pktlog_funcs { void *call[16]; };
#ifdef __powerpc__
extern struct pktlog_funcs *g_pktlog_funcs;
#define HOOKS (&g_pktlog_funcs)
#else
/* Looked up when loaded: the MIPS releases name the driver differently. */
static struct pktlog_funcs **hooks;
#define HOOKS hooks
#endif

static int nothing(void) { return 0; }

/* what: the received buffer, its status (rate 10, flags 28), the driver's buffer */
static int ath_heard(void *sc, void *const *what, u32 flags)
{
    const u8 *data = what[0], *rs = what[1];
    u32 rate, f;

    if (!data || !rs || rs[6] || RD16(rs, 4) < 24) return 0;
    if (rs[25]) return 0;                        /* more of its aggregate follows */
    rate = rs[10];
    f = RD32(rs, 28);
    heard(data + 48, rate & 0x80 ? symbol_rate(f & 8 ? 1 : 0, ((rate & 0x7f) >> 3) + 1, rate & 7, f & 4) : legacy_rate(rate));
    return 0;
}

static struct pktlog_funcs listener = {
    { nothing, nothing, nothing, nothing, ath_heard, nothing, nothing, nothing,
      nothing, nothing, nothing, nothing, nothing, nothing, nothing, nothing }
};

/* ---- the offload radio --------------------------------------------------- */
#ifdef __powerpc__

#define EVENT_RX 258
struct wdi_listener {
    void (*callback)(void *pdev, u32 event, void *data, u16 peer, u32 status);
    void *context;
    struct wdi_listener *next, *prev;
};

/*
 * The rate stands in the target's message (HTT rx indication) that the frame came with, which the listener is not
 * given: the driver's caller holds it in r30, and wdi_event_handler saved that register in its own frame. The message
 * is used only when it reads as one: its type, and the peer the listener was told.
 */
static const u8 *indication(const u32 *caller, u16 peer)
{
    u32 msg = caller[6], data;
    if (!IS_KERNEL(msg)) return 0;
    data = RD32(msg, 264);
    return data >= 0xc0000000u && RD32(data, 0) >> 16 == peer && (RD32(data, 0) & 0xff) == 1 ? (const u8 *)data : 0;
}

static void ol_heard(void *pdev, u32 event, void *skb, u16 peer, u32 status)
{
    const u8 *m;
    u32 word, a, b, k;

    if (!skb || status != 1 || !(m = indication(__builtin_frame_address(1), peer))) return;
    word = RD32(m, 8);
    a = RD32(m, 36);
    b = RD32(m, 40);
    if (!(word >> 31)) return;                   /* no start of a frame in it, so no rate */
    switch (a >> 24) {
    case 4:                                      /* legacy */
        k = legacy_rate((word >> 29 & 1 ? 0x18 : 8) | (word >> 25 & 7));
        break;
    case 8: case 9:                              /* HT */
        k = symbol_rate(a >> 7 & 1, (a >> 3 & 3) + 1, a & 7, b >> 7 & 1);
        break;
    case 12: case 13:                            /* VHT */
        k = symbol_rate(a & 3, (a >> 10 & 7) + 1, b >> 4 & 0xf, b & 1);
        break;
    default:
        return;
    }
    heard((const u8 *)((RD32(skb, 260) + 7) & ~7u) + 184, k);
}

static struct wdi_listener ol_listener = { ol_heard, 0, 0, 0 };
static void *listened;
static int (*sub)(void *pdev, struct wdi_listener *l, u32 event);
static int (*unsub)(void *pdev, struct wdi_listener *l, u32 event);

/* The offload radio's data path; null unless it points back at its radio. */
static void *data_path(void)
{
    u8 *dev = __dev_get_by_name(&init_net, "wifi1");
    u32 pdev;
    if (!dev) return 0;
    pdev = RD32(dev, 800 + 0x20000 - 31492);
    return IS_KERNEL(pdev) && RD32(pdev, 0) == (u32)(dev + 800) && IS_KERNEL(RD32(pdev, 28)) ? (void *)pdev : 0;
}

#endif

/* ---- the answer ---------------------------------------------------------- */

static u32 median(const struct station *s)
{
    u32 v[RECENT], x;
    int n = s->frames < RECENT ? s->frames : RECENT, i, j;
    for (i = 0; i < n; i++) {
        x = s->kbps[i];
        for (j = i; j > 0 && v[j - 1] > x; j--) v[j] = v[j - 1];
        v[j] = x;
    }
    return n ? v[n / 2] : 0;
}

static int get_rates(char *buffer, struct kernel_param *kp)
{
    int i, n = 0;
    for (i = 0; i < STATIONS && stations[i].used && n < 4000; i++) {
        const u8 *m = stations[i].mac;
        n += sprintf(buffer + n, "%02x%02x%02x%02x%02x%02x %u %u %u\n", m[0], m[1], m[2], m[3], m[4], m[5],
                     median(&stations[i]), stations[i].frames, (u32)jiffies - stations[i].seen);
    }
    return n;
}

static int no_set(const char *val, struct kernel_param *kp) { return -1; }

static const char param_rates[] = "rates";
static struct kernel_param __param_rates __attribute__((used, section("__param"), aligned(sizeof(void *)))) = {
    param_rates, 0400, 0, no_set, get_rates, { 0 }
};

#ifdef __powerpc__
int rxrate_init(void)
{
    sub = (void *)kallsyms_lookup_name("wdi_event_sub");
    unsub = (void *)kallsyms_lookup_name("wdi_event_unsub");
    if (sub && unsub && (listened = data_path()) && sub(listened, &ol_listener, EVENT_RX)) listened = 0;
    if (!*HOOKS) *HOOKS = &listener;
    printk("rmc_rxrate: 2.4 GHz %s, 5 GHz %s\n", *HOOKS == &listener ? "on" : "off", listened ? "on" : "off");
    if (*HOOKS != &listener && !listened) return -19;
    return 0;
}

void rxrate_exit(void)
{
    if (*HOOKS == &listener) *HOOKS = 0;
    if (listened && listened == data_path()) unsub(listened, &ol_listener, EVENT_RX);
    msleep(100);
}
#else
int rxrate_init(void)
{
    hooks = __symbol_get("g_pktlog_funcs");       /* holds the driver while this is loaded */
    if (!hooks) return -19;
    if (!__sync_bool_compare_and_swap(hooks, 0, &listener)) {
        __symbol_put("g_pktlog_funcs");
        return -16;                               /* a packet log is at work */
    }
    return 0;
}

void rxrate_exit(void)
{
    __sync_bool_compare_and_swap(hooks, &listener, 0);
    msleep(100);
    __symbol_put("g_pktlog_funcs");
}
#endif

#ifndef RXRATE_HOST_TEST
/* ---- the module header, as in wlan_fils.c -------------------------------- */

#ifdef __powerpc__
#define EXIT_AT 0x138
#define MODULE_SIZE 0x148
#else
#define EXIT_AT 0x120
#define MODULE_SIZE 0x130
#endif

struct module_stub {
    u32 state, list_next, list_prev;
    char name[64];
    u8 pad0[0xbc - 0x0c - 64];
    int (*init)(void);
    u8 pad1[EXIT_AT - 0xbc - 4];
    void (*exit)(void);
    u8 pad2[MODULE_SIZE - EXIT_AT - 4];
} __attribute__((packed));

struct module_stub __this_module __attribute__((section(".gnu.linkonce.this_module"), used, aligned(4))) = {
    .name = "rmc_rxrate", .init = rxrate_init, .exit = rxrate_exit,
};
static const char mod_license[] __attribute__((section(".modinfo"), used)) = "license=GPL";
#ifdef __powerpc__
static const char mod_depends[] __attribute__((section(".modinfo"), used)) = "depends=ath_pci";
static const char mod_vermagic[] __attribute__((section(".modinfo"), used)) = "vermagic=2.6.32.24 mod_unload ";
__asm__(".section .plt,\"ax\",@nobits\n\t.p2align 3\n\t.previous\n"
        ".section .init.plt,\"ax\",@nobits\n\t.p2align 3\n\t.previous\n");
#else
static const char mod_depends[] __attribute__((section(".modinfo"), used)) = "depends=";
static const char mod_vermagic[] __attribute__((section(".modinfo"), used)) = "vermagic=2.6.32.24 mod_unload MIPS32_R2 32BIT ";
#endif
#endif /* RXRATE_HOST_TEST */
