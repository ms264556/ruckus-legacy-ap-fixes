// SPDX-License-Identifier: MIT
/*
 * test.c - runs a module's own mesh-gari hooks on made-up frames, in user space.
 *
 * Built once for each CPU type with -DMODULE="<src/<arch>/wlanpatch.c>", and run
 * under qemu. The kernel is played by the functions below; the sk_buffs are laid
 * out with each of the module's own layouts.
 *
 *   test                          check every layout
 *   test <writable> <bridge> <push>   print the layout that 64 words of a real
 *                                     skb_make_writable(), br_handle_frame() and
 *                                     br_dev_queue_push_xmit() select
 */
#define init_module module_init_fn
#define cleanup_module module_exit_fn
#include MODULE

#include <stdio.h>
#include <string.h>

volatile unsigned long jiffies;
static u32 code[3][64], unused;
static int newer_firmware, failures;

int printk(const char *fmt, ...) { (void)fmt; return 0; }
unsigned long kallsyms_lookup_name(const char *n)
{
    if (!strcmp(n, "skb_make_writable")) return (unsigned long)code[0];
    if (!strcmp(n, "br_handle_frame")) return (unsigned long)code[1];
    if (!strcmp(n, "br_dev_queue_push_xmit")) return (unsigned long)code[2];
    if (!strcmp(n, "rks_mesh_gari_handler") && newer_firmware) return (unsigned long)&unused;
    return 0;
}

static void check(int ok, const char *what)
{
    if (!ok) { failures++; printf("FAIL %s\n", what); }
}

#ifdef MG_BRIDGE_HOOKS
/* The handlers the firmware's own modules set: they must still get every frame. */
static int inputs, outputs, synced;
static void firmware_input(void *skb) { (void)skb; inputs++; }
static int firmware_output(int arg, void *skb) { (void)skb; outputs++; return arg + 7; }
void (*br_l2uf_handler_hook)(void *) = firmware_input;
int (*calea_mirror_downlink_hook)(int, void *) = firmware_output;
void synchronize_net(void) { synced++; }
static int hooked(void)
{
    return br_l2uf_handler_hook != firmware_input && calea_mirror_downlink_hook != firmware_output;
}
#else
static struct nf_hook_ops *ops;
int nf_register_hooks(struct nf_hook_ops *o, unsigned int n) { ops = n == 4 ? o : 0; return 0; }
void nf_unregister_hooks(struct nf_hook_ops *o, unsigned int n) { (void)n; if (o == ops) ops = 0; }
static int hooked(void) { return ops != 0; }
#endif

#if defined(__mips__) || defined(__powerpc__)
int param_set_ulong(const char *v, struct kernel_param *k) { (void)v; (void)k; return 0; }
int param_get_ulong(char *b, struct kernel_param *k) { (void)b; (void)k; return 0; }
#elif defined(HAS_DRIVER)
const struct kernel_param_ops param_ops_ulong;
#endif

static const u8 GATEWAY[6] = { 0x02, 0, 0, 0, 0, 1 }, PARENT[6] = { 0x02, 0, 0, 0, 0, 2 };
static const u8 CHILD[6] = { 0x02, 0, 0, 0, 0, 3 }, CLIENT[6] = { 0x02, 0, 0, 0, 0, 4 };
static u8 buffer[1300], skb[512];
#define FRAME (buffer + 32)

/* The kernel's copy for one sk_buff of bytes that others may share. */
static u8 copied[sizeof(buffer)];
static int no_memory;
static int make_writable(void *s, unsigned int len)
{
    u32 *data = (u32 *)((u8 *)s + mg_skb->data);

    if (no_memory || len > *(u32 *)((u8 *)s + mg_skb->len)) return 0;
    memcpy(copied, buffer, sizeof(buffer));
    *data += copied - buffer;
    *(u32 *)((u8 *)s + (mg_skb->head ? mg_skb->head : mg_skb->mac_header)) += copied - buffer;
    return 1;
}
static u8 *frame_of_skb(void) { return mg_frame(skb, 14); }

enum { IN, THROUGH, OUT };      /* IN: to this AP itself */

/* Makes FRAME an sk_buff; its data starts after `pulled` header bytes. */
static void make_skb(const struct mg_layout *l, const char *dev, u32 length, u32 pulled, u32 paged)
{
    u16 off = 32;

    memset(skb, 0, sizeof(skb));
    *(u32 *)(skb + l->len) = length - pulled;
    *(u32 *)(skb + l->data_len) = paged;
    *(u32 *)(skb + l->data) = (u32)(FRAME + pulled);
    memcpy(skb + l->protocol, FRAME + 12, 2);
    if (l->head) {
        *(u32 *)(skb + l->head) = (u32)buffer;
        memcpy(skb + l->mac_header, &off, 2);
    } else
        *(u32 *)(skb + l->mac_header) = (u32)FRAME;
    if (l->dev)
        *(u32 *)(skb + l->dev) = (u32)dev;
}

/* Takes FRAME into the bridge from dev, through it from dev to eth0, or out of it. */
static void run(const struct mg_layout *l, int way, const char *dev, u32 length, u32 paged)
{
#ifdef MG_BRIDGE_HOOKS
    int in = inputs, out = outputs;

    if (way != OUT) {
        make_skb(l, dev, length, 14, paged);
        br_l2uf_handler_hook(skb);
        check(inputs == in + 1, "the firmware's input handler runs");
    }
    if (way != IN) {
        make_skb(l, "eth0", length, 14, paged);
        check(calea_mirror_downlink_hook(3, skb) == 10 && outputs == out + 1,
              "the firmware's output handler runs");
    }
#else
    static const u8 number[] = { 1, 2, 3 };
    unsigned int i, pass, verdict = 0;

    make_skb(l, 0, length, way == OUT ? 0 : 14, paged);
    for (pass = 0; pass < 2; pass++)
        for (i = 0; i < 4; i++)
            if (ops[i].hooknum == (pass ? number[way] : 0) && ops[i].pf == 7 && (pass || way != OUT))
                verdict += ops[i].hook(0, skb, dev, 0, 0);
    check(verdict == (way == OUT ? 1 : 2), "the frame goes on");
#endif
}

static void beacon(const u8 *mesh)
{
    memset(buffer, 0, sizeof(buffer));
    memset(FRAME, 0xff, 6);
    memcpy(FRAME + 6, mesh, 6);
    FRAME[12] = 0x88; FRAME[13] = 0xbc; FRAME[14] = 3;
    memcpy(FRAME + 22, mesh, 6);
}

/* An ARP reply (op 2) or request (op 1) from the gateway to `to`. */
static u32 arp(const u8 *to, int op, int vlan)
{
    static const u8 head[8] = { 0, 1, 8, 0, 6, 4, 0, 0 };
    u32 n = 12;

    memset(buffer, 0, sizeof(buffer));
    memcpy(FRAME, to, 6);
    memcpy(FRAME + 6, GATEWAY, 6);
    if (vlan) { FRAME[n] = 0x81; FRAME[n + 3] = 10; n += 4; }
    FRAME[n] = 0x08; FRAME[n + 1] = 0x06; n += 2;
    memcpy(FRAME + n, head, 8);
    FRAME[n + 7] = op;
    memcpy(FRAME + n + 8, GATEWAY, 6);
    memcpy(FRAME + n + 18, to, 6);
    return n + 28;
}

/* Whether the bridge forwarding the reply marks it, touching nothing else. */
static int marked(const struct mg_layout *l, const char *in, const u8 *to, int op, int vlan, u32 paged)
{
    u8 before[sizeof(buffer)];
    u32 n = arp(to, op, vlan);
    int m;

    memcpy(before, buffer, sizeof(buffer));
    run(l, THROUGH, in, n, paged);
    m = !memcmp(FRAME + 6, PARENT, 6);
    memcpy(before + 32 + 6, m ? PARENT : GATEWAY, 6);
    check(!memcmp(before, buffer, sizeof(buffer)), "only the source address changes");
    return m;
}

static void reset(void)
{
    memset(mg_nbr, 0, sizeof(mg_nbr));
    mg_own_known = mg_marked = my_air = my_said = 0;
}

#define BEACON 1210
#define SCORE 0x3ce

/* A whole beacon as 3.6.2 and 5.2.2 send it, with the candidate score 0x0962. */
static void full_beacon(const u8 *mesh, char state, u8 flags, const u8 *parent)
{
    u8 *path = FRAME + 0x2e0;

    beacon(mesh);
    FRAME[0x21] = flags; FRAME[0x22] = state;
    FRAME[0x2b6] = FRAME[0x3b8] = 0xdd;
    FRAME[0x2de] = 2;
    memcpy(path, GATEWAY, 6); path += 6;        /* some root */
    if (parent) { memcpy(path, parent, 6); path += 6; }
    memcpy(path, mesh, 6); path += 6;
    FRAME[0x2df] = path - (FRAME + 0x2e0);
    FRAME[SCORE] = 0x09; FRAME[SCORE + 1] = 0x62;
}

/* This AP, with the state its beacon shows. */
static void own(const struct mg_layout *l, char state, u8 flags)
{
    full_beacon(PARENT, state, flags, 0);
    run(l, OUT, "eth0", BEACON, 0);
}

/*
 * Whether the score of the beacon in FRAME is cleared for this AP, and nothing else;
 * the same beacon goes on to another wired port as it came.
 */
static int cleared(const struct mg_layout *l, const char *in, u32 length, u32 paged)
{
    u8 before[sizeof(buffer)], came[sizeof(buffer)], *m;
    int c;

    memcpy(before, buffer, sizeof(buffer));
    memcpy(came, buffer, sizeof(buffer));
    run(l, IN, in, length, paged);
    m = frame_of_skb();
    c = !(m[SCORE] | m[SCORE + 1]);
    if (c) before[32 + SCORE] = before[32 + SCORE + 1] = 0;
    check(!memcmp(before, m - 32, sizeof(buffer)), "only the score changes");
#ifndef MG_BRIDGE_HOOKS
    check(!memcmp(came, buffer, sizeof(buffer)), "the bytes others share stay as they are");
#endif
#ifdef MG_BRIDGE_HOOKS
    if (c) run(l, OUT, in, length, paged);      /* the same frame, that came in once */
#else
    run(l, THROUGH, in, length, paged);
#endif
    check(!memcmp(came, frame_of_skb() - 32, sizeof(buffer)), "another port gets it as it came");
    memcpy(buffer, came, sizeof(buffer));
    return c;
}

/* A beacon from the wired neighbour CHILD. */
static int yields(const struct mg_layout *l, char state, u8 flags, const u8 *parent)
{
    full_beacon(CHILD, state, flags, parent);
    return !cleared(l, "eth0", BEACON, 0);
}

static void test_yield(const struct mg_layout *l)
{
    /* Neither has an uplink, as at a cold start: both see each other's candidate. */
    own(l, 'I', 0x00);
    check(yields(l, 'I', 0x00, 0), "without an uplink of its own nothing changes");
    own(l, 'C', 0x00);
    check(yields(l, 'I', 0x00, 0), "nor while it agrees on one");
    own(l, 'W', 0x02);
    check(yields(l, 'I', 0x00, 0), "nor while it connects");
    own(l, 'R', 0x04);
    check(yields(l, 'I', 0x00, 0), "nor as a root");
    own(l, 'K', 0x08);
    check(yields(l, 'I', 0x00, 0), "nor behind another AP's cable");

    /* One gets it over the air: the other may not take it away, and takes the cable. */
    own(l, 'M', 0x0a);
    check(!yields(l, 'I', 0x00, 0), "a neighbour without an uplink does not take it");
    check(!yields(l, 'K', 0x08, PARENT), "nor one that hangs on this AP");
    check(yields(l, 'K', 0x08, CLIENT), "one behind another AP does");
    check(yields(l, 'K', 0x08, 0), "as does one whose path does not show this AP");

    /* Both over the air at the same moment, or about to be: as the firmware does it. */
    check(yields(l, 'M', 0x0a, 0), "one with a wireless uplink does");
    check(yields(l, 'W', 0x02, 0), "one that connects does");
    check(yields(l, 'C', 0x00, 0) && yields(l, 'C', 0x08, PARENT), "one that is about to does");

    /* The neighbour has, or may have, the wired LAN. */
    check(yields(l, 'R', 0x04, 0), "a root does");
    check(yields(l, 'I', 0x04, 0) && yields(l, 'K', 0x0c, PARENT), "one flagged as a root does");
    check(yields(l, 'K', 0x18, PARENT) && yields(l, 'I', 0x10, 0), "one with priority does");
    check(yields(l, 'I', 0x08, 0), "one with an unknown uplink does");
    check(yields(l, '-', 0x00, 0), "one that is starting does");

    /* It loses its uplink and gets it back within seconds. */
    check(!yields(l, 'I', 0x00, 0) && yields(l, 'M', 0x0a, 0) && !yields(l, 'I', 0x00, 0) &&
          yields(l, 'R', 0x04, 0), "every beacon counts for itself");

    /* This AP's own link dies meanwhile, seen in its next beacon, or it falls silent. */
    check(!yields(l, 'I', 0x00, 0), "still kept");
    own(l, 'I', 0x00);
    check(yields(l, 'I', 0x00, 0), "with its uplink gone nothing is kept");
    own(l, 'M', 0x0a);
    jiffies += 5001;
    check(yields(l, 'I', 0x00, 0), "nor on an old beacon of its own");
    own(l, 'M', 0x08);
    check(yields(l, 'I', 0x00, 0), "nor in M without a connection");
    own(l, 'M', 0x0a);

    full_beacon(CHILD, 'I', 0x00, 0);
    check(!cleared(l, "wlan62", BEACON, 0), "a beacon over the air is left alone");
    full_beacon(PARENT, 'I', 0x00, 0);
    check(!cleared(l, "eth0", BEACON, 0), "its own that came back is left alone");
    full_beacon(CHILD, 'I', 0x00, 0);
    check(!cleared(l, "eth0", BEACON, 300), "a beacon outside the linear part is left alone");
    full_beacon(CHILD, 'I', 0x00, 0);
    check(!cleared(l, "eth0", 0x3cf, 0), "a short beacon is left alone");
    full_beacon(CHILD, 'I', 0x00, 0); FRAME[0x3b8] = 0;
    check(!cleared(l, "eth0", BEACON, 0), "another layout is left alone");
#ifndef MG_BRIDGE_HOOKS
    no_memory = 1;
    check(yields(l, 'I', 0x00, 0), "without memory for a copy nothing changes");
    no_memory = 0;
#endif
    full_beacon(CHILD, 'K', 0x08, PARENT); FRAME[0x2df] = 0xff;
    check(!cleared(l, "eth0", BEACON, 0), "a path of an impossible length is left alone");
}

static int start(void)
{
#ifdef HAS_DRIVER
    static u32 driver[64];
    wlan_base = (unsigned long)driver;
    wlan_size = sizeof(driver);
#endif
    return module_init_fn();
}

static void test_layout(const struct mg_layout *l)
{
    u32 i, *word;
    u8 other[6];

    memset(code, 0, sizeof(code));
    for (i = 0; i < MG_PROOFS; i++)
        code[l->proof[i].in][3 + i] = l->proof[i].word;

    for (i = 0; i < MG_PROOFS; i++) {
        word = &code[l->proof[i].in][3 + i];
        if (!*word || (i && *word == word[-1]) || (i + 1 < MG_PROOFS && *word == word[1]))
            continue;
        *word ^= 1;
        check(start() == -19 && !hooked(), "an unknown layout is declined");
        *word ^= 1;
    }
    newer_firmware = 1;
    check(start() == -19 && !hooked(), "a firmware with the feature is declined");
    newer_firmware = 0;
    check(start() == 0 && hooked() && mg_skb == l, "the layout is recognised");
    if (!hooked()) return;

    check((unsigned long)mg_make_writable == (unsigned long)code[0], "the kernel's function is found");
    mg_make_writable = make_writable;

    jiffies = 1000;
    check(!marked(l, "wlan63", CHILD, 2, 0, 0), "nothing is marked before any beacon");
    beacon(PARENT); run(l, OUT, "eth0", 60, 0);
    check(!marked(l, "wlan63", CHILD, 2, 0, 0), "no wired neighbour is known yet");
    beacon(CHILD); run(l, IN, "wlan62", 60, 0);
    check(!marked(l, "wlan63", CHILD, 2, 0, 0), "a wireless neighbour does not count");
    beacon(CHILD); run(l, IN, "eth0", 60, 0);
    check(marked(l, "wlan63", CHILD, 2, 0, 0), "a reply from wlan63 is marked");
    check(marked(l, "wlan31", CHILD, 2, 0, 0), "a reply from wlan31 is marked");
    check(marked(l, "wlan63", CHILD, 2, 1, 0), "a VLAN-tagged reply is marked");
    check(!marked(l, "eth0", CHILD, 2, 0, 0), "a reply from the wire is left alone");
    check(!marked(l, "wlan0", CHILD, 2, 0, 0), "a reply from a client WLAN is left alone");
    check(!marked(l, "wlan63", CHILD, 1, 0, 0), "a request is left alone");
    check(!marked(l, "wlan63", CLIENT, 2, 0, 0), "a client's reply is left alone");
    check(!marked(l, "wlan63", CHILD, 2, 0, 20), "a reply outside the linear part is left alone");
#ifdef MG_BRIDGE_HOOKS
    beacon(CHILD); run(l, THROUGH, "eth1", 60, 0);
    check(mg_same(mg_own, PARENT), "a forwarded wired beacon is not the AP's own");
    beacon(CLIENT); run(l, THROUGH, "wlan62", 60, 0);
    check(mg_same(mg_own, PARENT), "a forwarded wireless beacon is not the AP's own");
    i = arp(CHILD, 2, 0); run(l, IN, "wlan63", i, 0);
    jiffies += 100;
    i = arp(CHILD, 2, 0); run(l, OUT, "eth0", i, 0);
    check(memcmp(FRAME + 6, PARENT, 6), "a note does not outlive its reply");
    check(synced == 0, "nothing waits before unloading");
#endif
    jiffies += 60001;
    check(!marked(l, "wlan63", CHILD, 2, 0, 0), "an old neighbour is forgotten");

    for (i = 0; i < 40; i++) {          /* more neighbours than slots */
        memcpy(other, CHILD, 6); other[4] = 1; other[5] = i; jiffies += 10;
        beacon(other); run(l, IN, "eth1", 60, 0);
    }
    check(marked(l, "wlan63", other, 2, 0, 0), "the newest neighbour has a slot");
    test_yield(l);
    module_exit_fn();
    check(!hooked(), "unloading removes the hooks");
#ifdef MG_BRIDGE_HOOKS
    check(br_l2uf_handler_hook == firmware_input && calea_mirror_downlink_hook == firmware_output,
          "unloading puts the firmware's handlers back");
    check(synced == 1, "unloading waits for the hooks to be idle");
    synced = 0;
#endif
    reset();
}

static int load(const char *path, u32 *to)
{
    FILE *f = fopen(path, "rb");
    int ok = f && fread(to, 4, 64, f) == 64;
    if (f) fclose(f);
    return ok;
}

int main(int argc, char **argv)
{
    u32 i, n = sizeof(mg_layouts) / sizeof(mg_layouts[0]);

    if (argc == 4) {
        if (!load(argv[1], code[0]) || !load(argv[2], code[1]) || !load(argv[3], code[2])) return 2;
        if (start()) { printf("no layout matches\n"); return 1; }
        printf("layout %d: len 0x%x data 0x%x\n", (int)(mg_skb - mg_layouts), mg_skb->len, mg_skb->data);
        return 0;
    }
    for (i = 0; i < n; i++)
        test_layout(&mg_layouts[i]);
    printf("%s: %u layout(s), %d failure(s)\n", MODULE, (unsigned)n, failures);
    return failures != 0;
}
