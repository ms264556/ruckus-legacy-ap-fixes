/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * wlanpatch.c (ARM, 4.4.60) - mesh-gari for the R730 on 3.6.
 *
 * The R730 has a different radio driver (umac.ko, no wlan.ko) with none of the
 * wlan.ko bugs, so this module only marks gateway ARP replies for a mesh AP
 * cabled to this one (../common/mesh_gari.h). Its one parameter is listed_wifi (../common/listed_wifi.h).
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

/* ---- listed-wifi: kernel offsets ----------------------------------------- */

#include "../common/listed_wifi_layout.h"

static const struct lw_layout lw_layouts[] = {
    {   /* 4.4.60: 10.1 and 10.3 */
        .len = 0xb0, .data_len = 0xb4, .data = 0x10c, .mac_header = 0xf2, .head = 0x108,
        .dev = 0x14, .vlan = 0xac,
        .vlan_shift = 4, .dev_port = 0x22c, .mode = 0x118,
        .fdb_mac = 20, .fdb_local = 28, .fdb_vlan = 26, .hash = 24,
        .addr_first = 1, .lookup = "__br_fdb_get",
        .proof = {
            { 0xe59710b0u, LW_COPY    },   /* len */
            { 0xe59610b4u, LW_COPY    },   /* data_len */
            { 0xe596210cu, LW_COPY    },   /* data */
            { 0xe1d46fb2u, LW_FINISH  },   /* mac_header */
            { 0xe5947108u, LW_FINISH  },   /* head */
            { 0xe5922014u, LW_FINISH  },   /* dev */
            { 0xe1d49abcu, LW_FINISH  },   /* vlan */
            { 0xe1a09229u, LW_FINISH  },   /* its high 12 bits */
            { 0xe592822cu, LW_FINISH  },   /* dev_port */
            { 0xe5d83011u, LW_FINISH  },   /* port state */
            { 0xe5985000u, LW_FINISH  },   /* port bridge */
            { 0xe5902008u, LW_FINISH  },   /* fdb port */
            { 0xe5d52118u, LW_DELIVER },   /* port mode */
            { 0xe5953004u, LW_DELIVER },   /* port dev */
            { 0xe1d311bau, LW_LOOKUP  },   /* fdb vlan */
            { 0xe5d3201cu, LW_LOOKUP  },   /* fdb local */
        },
    },
    {   /* 4.4.60: 10.5 */
        .len = 0xb8, .data_len = 0xbc, .data = 0x114, .mac_header = 0xfa, .head = 0x110,
        .dev = 0x20, .vlan = 0xb4,
        .vlan_shift = 4, .dev_port = 0x22c, .mode = 0x118,
        .fdb_mac = 20, .fdb_local = 28, .fdb_vlan = 26, .hash = 24,
        .addr_first = 1, .lookup = "__br_fdb_get",
        .proof = {
            { 0xe59710b8u, LW_COPY    },   /* len */
            { 0xe59610bcu, LW_COPY    },   /* data_len */
            { 0xe5962114u, LW_COPY    },   /* data */
            { 0xe1d46fbau, LW_FINISH  },   /* mac_header */
            { 0xe5947110u, LW_FINISH  },   /* head */
            { 0xe5922020u, LW_FINISH  },   /* dev */
            { 0xe1d49bb4u, LW_FINISH  },   /* vlan */
            { 0xe1a09229u, LW_FINISH  },   /* its high 12 bits */
            { 0xe592822cu, LW_FINISH  },   /* dev_port */
            { 0xe5d83011u, LW_FINISH  },   /* port state */
            { 0xe5985000u, LW_FINISH  },   /* port bridge */
            { 0xe5902008u, LW_FINISH  },   /* fdb port */
            { 0xe5d52118u, LW_DELIVER },   /* port mode */
            { 0xe5953004u, LW_DELIVER },   /* port dev */
            { 0xe1d311bau, LW_LOOKUP  },   /* fdb vlan */
            { 0xe5d3201cu, LW_LOOKUP  },   /* fdb local */
        },
    },
};

#include "../common/listed_wifi.h"

/* ---- 4.4.60 module parameters -------------------------------------------- */
struct kernel_param;
struct kernel_param_ops {
    unsigned int flags;
    int (*set)(const char *val, const struct kernel_param *kp);
    int (*get)(char *buffer, const struct kernel_param *kp);
    void (*free)(void *arg);
};
struct kernel_param {
    const char *name;
    void *mod;
    const struct kernel_param_ops *ops;
    unsigned short perm;
    signed char level;
    unsigned char flags;
    union { void *arg; const void *str; const void *arr; };
};

/* The devices of the listed-wifi rule; the controller writes it while the module runs. */
static int lw_param_set(const char *val, const struct kernel_param *kp) { (void)kp; return lw_set_devices(val); }
static int lw_param_get(char *buffer, const struct kernel_param *kp) { (void)kp; return lw_get_devices(buffer); }
static const struct kernel_param_ops lw_param_ops = { .set = lw_param_set, .get = lw_param_get };
static const struct kernel_param __param_listed_wifi
    __attribute__((section("__param"), used, aligned(sizeof(void *)))) = {
        .name = "listed_wifi", .ops = &lw_param_ops, .perm = 0600
};

int init_module(void)
{
    return mg_start() | lw_start() ? 0 : -19;    /* -ENODEV: nothing to fix on this firmware */
}

void cleanup_module(void)
{
    lw_stop();
    mg_stop();
}
