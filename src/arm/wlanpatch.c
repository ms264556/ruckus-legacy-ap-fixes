/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * wlanpatch.c (ARM) - mesh-gari for 3.14.43 ARMv7 APs.
 *
 * It marks gateway ARP replies for a mesh AP cabled to this one
 * (../common/mesh_gari.h).  It hooks the bridge and changes no driver code.
 *
 * It carries no mesh-vlan-rx rule.  The ARM drivers (ZoneDirector 10.5.1.x,
 * SmartZone 5.2.2, Unleashed 200.x) do not have the MIPS bug: on a mesh VAP
 * they take the two padding bytes out of an 802.1Q frame only when the bytes
 * after the tag show that the padding is there (check_l2uf_hw_padding() and an
 * IPv4/ARP/IPv6 EtherType two bytes late).  Up to v0.1.12 this module turned
 * the `bne` after `cmp r3,#0x8100` into `b`, which skipped that code and left
 * the padding in every padded frame.  tests/mesh-vlan-rx runs the driver code
 * both ways.  See docs/mesh-vlan-rx.md.
 *
 * The MCS/HT-cap bug is NOT present in the ARM driver either (its
 * ieee80211_add_htcap encodes the Tx MCS Set byte correctly); that fix is
 * MIPS-only.  See docs/mcs-htcap.md.
 *
 * wlan_base and wlan_size are still accepted, as the start hook passes them,
 * and are not used.
 *
 *   insmod wlanpatch-arm.ko wlan_base=0x... wlan_size=...
 */
typedef unsigned char u8;
typedef unsigned int u32;

/* ---- 3.14.43 module parameters ------------------------------------------- */

struct kernel_param;
struct kernel_param_ops {
    int (*set)(const char *val, const struct kernel_param *kp);
    int (*get)(char *buffer, const struct kernel_param *kp);
    void (*free)(void *arg);
};
struct kernel_param {
    const char *name;
    const struct kernel_param_ops *ops;
    unsigned short perm;
    signed char level;
    unsigned char flags;
    union { void *arg; const void *str; const void *arr; };
};

extern const struct kernel_param_ops param_ops_ulong;
extern unsigned long kallsyms_lookup_name(const char *name);
extern int printk(const char *fmt, ...);

/* ---- mesh-gari: sk_buff layout ------------------------------------------- */

#define MG_BRIDGE_HOOKS
#include "../common/mesh_layout.h"

static const struct mg_layout mg_layouts[] = {
    {   /* 3.6 on C110, E510, H320, H510, R510 and T310 */
        .len = 0xa4, .data_len = 0xa8, .protocol = 0xba, .data = 0x10c,
        .mac_header = 0xf0, .head = 0x108, .dev = 0x14,
        .proof = {
            { 0xe59030a4u, 0 },     /* ldr  len        */
            { 0xe59020a8u, 0 },     /* ldr  data_len   */
            { 0xe590410cu, 0 },     /* ldr  data       */
            { 0xe1d42bbau, 1 },     /* ldrh protocol   */
            { 0xe1d47fb0u, 1 },     /* ldrh mac_header */
            { 0xe5948108u, 1 },     /* ldr  head       */
            { 0xe5943014u, 2 },     /* ldr  dev        */
        },
    },
    {   /* 3.6 on R610, R710, R720, T610, T710 and T811CM */
        .len = 0xa8, .data_len = 0xac, .protocol = 0xbe, .data = 0x110,
        .mac_header = 0xf4, .head = 0x10c, .dev = 0x14,
        .proof = {
            { 0xe59030a8u, 0 },     /* ldr  len        */
            { 0xe59020acu, 0 },     /* ldr  data_len   */
            { 0xe5904110u, 0 },     /* ldr  data       */
            { 0xe1d42bbeu, 1 },     /* ldrh protocol   */
            { 0xe1d47fb4u, 1 },     /* ldrh mac_header */
            { 0xe594810cu, 1 },     /* ldr  head       */
            { 0xe5943014u, 2 },     /* ldr  dev        */
        },
    },
};

#include "../common/mesh_gari.h"

unsigned long wlan_base;
unsigned long wlan_size;

static const struct kernel_param __param_wlan_base
    __attribute__((section("__param"), used)) = {
        .name = "wlan_base", .ops = &param_ops_ulong, .arg = &wlan_base
    };
static const struct kernel_param __param_wlan_size
    __attribute__((section("__param"), used)) = {
        .name = "wlan_size", .ops = &param_ops_ulong, .arg = &wlan_size
    };

int init_module(void)
{
    return mg_start() ? 0 : -19;    /* -ENODEV: nothing to fix on this firmware */
}

void cleanup_module(void)
{
    mg_stop();
}
