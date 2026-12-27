// SPDX-License-Identifier: MIT
/*
 * test.c - runs the module's own guest-page part on made-up frames, in user space under qemu-mips. The driver and the
 * kernel are played by the functions below; frames the part offers to a program end up in netif_rx().
 *
 *   test                             every check
 *   test <reg> <dnat> <deliver> <policy>   files with the real driver's register_xmit_to_ac(), net80211_dnat_in_handler(),
 *                                    ieee80211_deliver_data() and tac_check_policy(): is this driver recognised?
 */
#define init_module module_init_fn
#define cleanup_module module_exit_fn
#include MODULE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

volatile unsigned long jiffies;
static int failures;
static void check(int ok, const char *what) { if (!ok) { failures++; printf("FAIL %s\n", what); } }

int printk(const char *f, ...) { (void)f; return 0; }
int param_set_ulong(const char *v, struct kernel_param *k) { (void)v; (void)k; return 0; }
int param_get_ulong(char *b, struct kernel_param *k) { (void)b; (void)k; return 0; }

/* ---- the driver ---- */
static gp_exit_fn driver_slot;
static int afmod_calls;
static int afmod_exit(void *skb, u16 *info, u32 arg) { (void)skb; (void)info; afmod_calls++; return (int)arg + 7; }
static int afmod_new(void *skb, u16 *info, u32 arg) { (void)skb; (void)info; (void)arg; afmod_calls += 100; return 1; }
static u32 dnat[64], deliver[288], policy[96];
static int have_afmod = 1;
/* As the driver's: the pointer's address stands in the code. */
__asm__(".text\n.set push\n.set noreorder\n.set noat\n.globl register_xmit_to_ac\nregister_xmit_to_ac:\n"
        "lui $2,%hi(driver_slot)\njr $31\nsw $4,%lo(driver_slot)($2)\n.set pop\n");

unsigned long kallsyms_lookup_name(const char *n)
{
    if (!strcmp(n, "net80211_dnat_in_handler")) return (unsigned long)dnat;
    if (!strcmp(n, "ieee80211_deliver_data")) return (unsigned long)deliver;
    if (!strcmp(n, "tac_check_policy")) return (unsigned long)policy;
    if (!strcmp(n, "lwapp_xmit_to_ac")) return have_afmod ? (unsigned long)afmod_exit : 0;
    return 0;
}

/* ---- the kernel ---- */
static u8 skb[0xc0], frame[2048], lo;
static int offered, dropped, synced, slot_at_sync_is_ours;
static struct gp_notifier *notifier;
char init_net[4];
void *dev_get_by_name(void *net, const char *n) { return net == init_net && !strcmp(n, "lo") ? &lo : 0; }
void synchronize_net(void) { synced++; slot_at_sync_is_ours = driver_slot == gp_exit; }
int register_module_notifier(struct gp_notifier *n) { notifier = n; return 0; }
int unregister_module_notifier(struct gp_notifier *n) { if (n == notifier) notifier = 0; return 0; }
void dev_kfree_skb_any(void *s) { check(s == skb, "drops the frame itself"); dropped++; }
unsigned char *skb_pull(void *s, unsigned int n)
{
    u32 *len = (u32 *)((u8 *)s + GP_LEN);
    if (n > *len) return 0;
    *len -= n;
    return *(u8 **)((u8 *)s + GP_DATA) += n;
}
u16 eth_type_trans(void *s, void *dev)
{
    u8 *h = *(u8 **)((u8 *)s + GP_DATA);
    *(void **)((u8 *)s + GP_DEV) = dev;
    skb_pull(s, 14);
    return (u16)(h[12] << 8 | h[13]);
}
int netif_rx(void *s) { check(s == skb, "offers the frame itself"); offered++; return 0; }

/* ---- frames ---- */
static u32 redirect[8], dev[256];
static const u8 BSSID[6] = { 2, 0, 0, 0, 0, 1 }, GUEST[6] = { 2, 0, 0, 0, 0, 2 }, ROUTER[6] = { 2, 0, 0, 0, 0, 3 };
static u8 *ip;

/* A SYN to 192.0.2.1:80; qos adds the four bytes the driver leaves in front. Returns the frame's length. */
static u32 make(int qos)
{
    u32 h = qos ? 28 : 24;

    memset(skb, 0, sizeof(skb));
    memset(frame, 0, sizeof(frame));
    frame[0] = qos ? 0x88 : 0x08;
    frame[1] = 1;
    memcpy(frame + 4, BSSID, 6);
    memcpy(frame + 10, GUEST, 6);
    memcpy(frame + 16, ROUTER, 6);
    memcpy(frame + h, "\xaa\xaa\x03\0\0\0\x08\0", 8);
    ip = frame + h + 8;
    ip[0] = 0x45; ip[3] = 40; ip[6] = 0x40; ip[8] = 64; ip[9] = 6;
    memcpy(ip + 12, "\x0a\0\0\x05\xc0\0\2\1", 8);
    ip[20] = 0x99; ip[21] = 1; ip[23] = 80; ip[32] = 0x50; ip[33] = 2;
    *(u32 *)(skb + GP_LEN) = h + 8 + 40;
    *(u8 **)(skb + GP_DATA) = frame;
    dev[GP_REDIRECT / 4] = (u32)redirect;
    *(void **)(skb + GP_DEV) = dev;
    return h + 8 + 40;
}

enum { OFFERED, DROPPED, TO_AFMOD };
static void expect(int what, const char *name)
{
    u16 info[8] = { 5, 1 };
    int o = offered, d = dropped, a = afmod_calls, r = driver_slot(skb, info, 3);

    check(offered - o == (what == OFFERED) && dropped - d == (what == DROPPED) && afmod_calls - a == (what == TO_AFMOD), name);
    check(r == (what == TO_AFMOD ? 10 : 1), name);
}

static u32 *load(const char *path, u32 *to, u32 words)
{
    FILE *f = fopen(path, "rb");
    memset(to, 0, words * 4);
    if (!f || !fread(to, 4, words, f)) exit(2);
    fclose(f);
    return to;
}

int main(int argc, char **argv)
{
    u32 n, i;

    if (argc == 5) {
        u32 *reg = load(argv[1], calloc(4, 4), 3);
        load(argv[2], dnat, 64); load(argv[3], deliver, 288); load(argv[4], policy, 96);
        for (i = 0; i < sizeof(gp_proof) / sizeof(gp_proof[0]); i++)
            if (!gp_shows(gp_proof[i].fn, gp_proof[i].word, gp_proof[i].within)) { printf("proof %u missing\n", i); return 1; }
        if (reg[0] >> 16 != 0x3c02 || reg[1] != 0x03e00008u || reg[2] >> 16 != 0xac44) { puts("register_xmit_to_ac differs"); return 1; }
        puts("recognised");
        return 0;
    }

    /* The stand-ins' code: each offset once, with some register. */
    dnat[11] = 0x8c830000u | GP_DEV; dnat[13] = 0x8c620000u | GP_REDIRECT;
    deliver[16] = 0x8cb20000u | GP_DATA; deliver[200] = 0xa6420000u | GP_PROTOCOL;
    policy[32] = 0x8e820000u | GP_LEN; policy[31] = 0x8e830000u | GP_DATA_LEN;
    driver_slot = afmod_exit;

    /* Not this driver: nothing is changed. */
    u32 *words[] = { &dnat[11], &dnat[13], &deliver[16], &deliver[200], &policy[32], &policy[31] };
    for (i = 0; i < 6; i++) {
        u32 w = *words[i];
        *words[i] = w + 4;
        check(!gp_start() && driver_slot == afmod_exit && !notifier, "an unknown layout is left alone");
        *words[i] = w;
    }
    have_afmod = 0;
    check(!gp_start() && driver_slot == afmod_exit, "without afmod nothing is changed");
    have_afmod = 1;
    driver_slot = 0;
    check(!gp_start() && !driver_slot, "an exit nobody registered is left alone");
    driver_slot = afmod_exit;

    check(gp_start() && driver_slot == gp_exit && notifier, "starts on this driver");

    /* Interfaces the helper did not touch. */
    make(0); redirect[0] = 0x0ade0169; expect(TO_AFMOD, "the firmware's redirect goes on to afmod");
    make(0); dev[GP_REDIRECT / 4] = 0; expect(TO_AFMOD, "an interface without a redirect goes on to afmod");
    make(0); *(void **)(skb + GP_DEV) = 0; expect(TO_AFMOD, "a frame without an interface goes on to afmod");
    redirect[0] = 0;
    { u16 info[8] = { 5, 1, 0, 0, 0, 1 }; int a = afmod_calls; make(0);
      check(driver_slot(skb, info, 3) == 10 && afmod_calls == a + 1 && !offered && !dropped, "management frames go on to afmod"); }

    /* The guest's web request, with and without QoS. */
    for (i = 0; i < 2; i++) {
        u8 *h; n = make((int)i);
        expect(OFFERED, "a web request is offered");
        h = *(u8 **)(skb + GP_DATA) - 14;
        check(!memcmp(h, BSSID, 6) && !memcmp(h + 6, GUEST, 6) && h[12] == 0x88 && h[13] == 0xb5, "it names the BSSID and the guest");
        check(*(u8 **)(skb + GP_DATA) == ip && *(u32 *)(skb + GP_LEN) == 40 && ip[0] == 0x45 && ip[23] == 80, "and carries the IP packet");
        check(*(u16 *)(skb + GP_PROTOCOL) == GP_ETHERTYPE && *(void **)(skb + GP_DEV) == &lo, "on lo with the part's EtherType");
    }

    /* Everything else of the redirect is dropped. */
    make(0); ip[22] = 1; ip[23] = 0xbb; expect(DROPPED, "HTTPS");
    make(0); ip[9] = 17; expect(DROPPED, "UDP");
    make(0); ip[0] = 0x46; expect(DROPPED, "IP options");
    make(0); ip[6] = 0x20; expect(DROPPED, "a first fragment");
    make(0); ip[7] = 1; expect(DROPPED, "a later fragment");
    make(0); ip[-2] = 0x86; ip[-1] = 0xdd; expect(DROPPED, "IPv6");
    make(0); ip[-8] = 0; expect(DROPPED, "no LLC header");
    make(0); frame[1] = 3; expect(DROPPED, "a bridge's frame");
    make(0); frame[1] = 2; expect(DROPPED, "a frame from an AP");
    make(0); frame[0] = 0x80; expect(DROPPED, "not a data frame");
    make(0); *(u32 *)(skb + GP_DATA_LEN) = 1; expect(DROPPED, "headers not in the linear part");
    make(0); *(u32 *)(skb + GP_DATA_LEN) = 5000; expect(DROPPED, "more paged than there is");
    for (i = 0; i < 2; i++)
        for (n = make((int)i); n--; ) { make((int)i); *(u32 *)(skb + GP_LEN) = n; expect(DROPPED, "cut short"); }

    /* Random frames: offered only when they are a web request, and never anything lost or handled twice. */
    srand(1);
    for (i = 0; i < 200000; i++) {
        int k, web; u32 h;
        n = make(rand() & 1);
        for (k = rand() % 6; k--; ) frame[rand() % 76] = (u8)rand();
        if (!(rand() & 7)) *(u32 *)(skb + GP_LEN) = n = (u32)rand() % 90;
        h = frame[0] & 0x80 ? 28 : 24; ip = frame + h + 8;
        web = n >= h + 48 && (frame[0] & 0x0c) == 8 && (frame[1] & 3) == 1 && !memcmp(ip - 8, "\xaa\xaa\x03\0\0\0\x08\0", 8)
            && ip[0] == 0x45 && !(ip[6] & 0x3f) && !ip[7] && ip[9] == 6 && !ip[22] && ip[23] == 80;
        expect(web ? OFFERED : DROPPED, "a random frame");
    }

    /* afmod registers anew, then goes. */
    { static u8 mod[64] = { 0 }; u16 info[8] = { 0 }; int a;
      strcpy((char *)mod + GP_MODULE_NAME, "afmod");
      redirect[0] = 1; make(0);
      driver_slot = afmod_new; notifier->call(notifier, 1, mod);
      check(driver_slot == afmod_new, "a module that is only loading changes nothing");
      notifier->call(notifier, 0, mod);
      a = afmod_calls;
      check(driver_slot == gp_exit && driver_slot(skb, info, 3) == 1 && afmod_calls == a + 100, "afmod's new function is used");
      strcpy((char *)mod + GP_MODULE_NAME, "afmod2"); notifier->call(notifier, 2, mod);
      check(gp_next == afmod_new, "another module's end changes nothing");
      strcpy((char *)mod + GP_MODULE_NAME, "afmod"); notifier->call(notifier, 2, mod);
      a = afmod_calls;
      check(!driver_slot(skb, info, 3) && afmod_calls == a && synced, "a gone afmod is not called");
      driver_slot = afmod_exit; notifier->call(notifier, 0, mod); }

    synced = 0;
    gp_stop();
    check(driver_slot == afmod_exit && !notifier && synced == 1 && !slot_at_sync_is_ours, "unloading puts afmod's function back, then waits");
    check(gp_start(), "starts again");
    driver_slot = afmod_new; gp_stop();
    check(driver_slot == afmod_new, "a function registered later stays");

    printf("guest-page: %s\n", failures ? "FAILED" : "ok");
    return failures != 0;
}
