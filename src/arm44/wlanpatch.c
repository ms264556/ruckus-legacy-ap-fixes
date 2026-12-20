/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * wlanpatch.c (ARM, 4.4.60) - mesh-gari for the R730 on 3.6.
 *
 * The R730 has a different radio driver (umac.ko, no wlan.ko) with none of the
 * wlan.ko bugs, so this module only marks gateway ARP replies for a mesh AP
 * cabled to this one (../common/mesh_gari.h). It takes no parameters.
 */
typedef unsigned char u8;
typedef unsigned int u32;

extern unsigned long kallsyms_lookup_name(const char *name);
extern int printk(const char *fmt, ...);

#define MG_BRIDGE_HOOKS
#include "../common/mesh_layout.h"

static const struct mg_layout mg_layouts[] = {
    {   /* 3.6 on R730 */
        .len = 0xb4, .data_len = 0xb8, .protocol = 0xf0, .data = 0x110,
        .mac_header = 0xf6, .head = 0x10c, .dev = 0x14,
        .proof = {
            { 0xe59030b4u, 0 },     /* ldr  len        */
            { 0xe59020b8u, 0 },     /* ldr  data_len   */
            { 0xe5904110u, 0 },     /* ldr  data       */
            { 0xe1d42fb0u, 1 },     /* ldrh protocol   */
            { 0xe1d47fb6u, 1 },     /* ldrh mac_header */
            { 0xe594810cu, 1 },     /* ldr  head       */
            { 0xe5940014u, 2 },     /* ldr  dev        */
        },
    },
};

#include "../common/mesh_gari.h"

int init_module(void)
{
    return mg_start() ? 0 : -19;    /* -ENODEV: nothing to fix on this firmware */
}

void cleanup_module(void)
{
    mg_stop();
}
