/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * wlanpatch.c (ARM) - runtime wlan.ko patcher for 3.14.43 ARMv7 APs.
 *
 * Carries the mesh RX VLAN inner-EtherType fix (bne -> b) for the ap-arm-*
 * families (ZoneDirector 10.5.1.x and SmartZone 5.2.2 share the bug).  The
 * ldrh/rev16/uxth/cmp/bne tail is identical in both builds; only the first
 * ldr differs because struct sk_buff moved by 12 bytes, so two signatures are
 * tried and whichever is present is patched.
 *
 * The MCS/HT-cap bug is NOT present in the ARM driver (its ieee80211_add_htcap
 * encodes the Tx MCS Set byte correctly), so there is no MCS rule here; that
 * fix is MIPS-only.  See docs/mcs-htcap.md.
 *
 * It also carries mesh-gari (../common/mesh_gari.h), which marks gateway ARP
 * replies for a mesh AP cabled to this one.
 *
 *   insmod wlanpatch-arm.ko wlan_base=0x... wlan_size=...
 */
#include "../common/patch_engine.h"

/* ---- 3.14.43 module parameters ------------------------------------------- */

struct kernel_param;
struct kernel_param_ops {
    unsigned int flags;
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

/* ---- listed-wifi: kernel offsets ----------------------------------------- */

#include "../common/listed_wifi_layout.h"

static const struct lw_layout lw_layouts[] = {
    {   /* 3.14.43: 10.1 and 10.3 */
        .len = 0xa4, .data_len = 0xa8, .data = 0x10c, .mac_header = 0xf0, .head = 0x108,
        .dev = 0x14, .vlan = 0xc4, .vlan_shift = 4, .dev_port = 0x1e4, .mode = 0xd0,
        .fdb_mac = 28, .fdb_local = 34, .fdb_vlan = 38, .hash = 24,
        .addr_first = 1, .lookup = "__br_fdb_get",
        .proof = {
            { 0xe59510a4u, LW_COPY    },   /* len */
            { 0xe59410a8u, LW_COPY    },   /* data_len */
            { 0xe594210cu, LW_COPY    },   /* data */
            { 0xe1d06fb0u, LW_FINISH  },   /* mac_header */
            { 0xe5907108u, LW_FINISH  },   /* head */
            { 0xe5902014u, LW_FINISH  },   /* dev */
            { 0xe1d43cb4u, LW_FINISH  },   /* vlan */
            { 0xe1a0a223u, LW_FINISH  },   /* its high 12 bits */
            { 0xe59291e4u, LW_FINISH  },   /* dev_port */
            { 0xe5d93011u, LW_FINISH  },   /* port state */
            { 0xe5995000u, LW_FINISH  },   /* port bridge */
            { 0xe5980008u, LW_FINISH  },   /* fdb port */
            { 0xe5d82022u, LW_FINISH  },   /* fdb local */
            { 0xe5d530d0u, LW_DELIVER },   /* port mode */
            { 0xe5953004u, LW_DELIVER },   /* port dev */
            { 0xe1d312b6u, LW_LOOKUP  },   /* fdb vlan */
        },
    },
    {   /* 3.14.43: 10.5 and 200.15 */
        .len = 0xac, .data_len = 0xb0, .data = 0x118, .mac_header = 0xfc, .head = 0x114,
        .dev = 0x20, .vlan = 0xd0, .vlan_shift = 4, .dev_port = 0x1e4, .mode = 0xd0,
        .fdb_mac = 28, .fdb_local = 34, .fdb_vlan = 38, .hash = 24,
        .addr_first = 1, .lookup = "__br_fdb_get",
        .proof = {
            { 0xe59510acu, LW_COPY    },   /* len */
            { 0xe59410b0u, LW_COPY    },   /* data_len */
            { 0xe5942118u, LW_COPY    },   /* data */
            { 0xe1d06fbcu, LW_FINISH  },   /* mac_header */
            { 0xe5907114u, LW_FINISH  },   /* head */
            { 0xe5902020u, LW_FINISH  },   /* dev */
            { 0xe1d43db0u, LW_FINISH  },   /* vlan */
            { 0xe1a0a223u, LW_FINISH  },   /* its high 12 bits */
            { 0xe59291e4u, LW_FINISH  },   /* dev_port */
            { 0xe5d93011u, LW_FINISH  },   /* port state */
            { 0xe5995000u, LW_FINISH  },   /* port bridge */
            { 0xe5980008u, LW_FINISH  },   /* fdb port */
            { 0xe5d82022u, LW_FINISH  },   /* fdb local */
            { 0xe5d520d0u, LW_DELIVER },   /* port mode */
            { 0xe5953004u, LW_DELIVER },   /* port dev */
            { 0xe1d312b6u, LW_LOOKUP  },   /* fdb vlan */
        },
    },
};

#include "../common/listed_wifi.h"

/* The devices of the listed-wifi rule; the controller writes it while the module runs. */
static int lw_param_set(const char *val, const struct kernel_param *kp) { (void)kp; return lw_set_devices(val); }
static int lw_param_get(char *buffer, const struct kernel_param *kp) { (void)kp; return lw_get_devices(buffer); }
static const struct kernel_param_ops lw_param_ops = { .set = lw_param_set, .get = lw_param_get };
static const struct kernel_param __param_listed_wifi
    __attribute__((section("__param"), used, aligned(sizeof(void *)))) = {
        .name = "listed_wifi", .ops = &lw_param_ops, .perm = 0600
};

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

/* ---- ARM instruction-stream flush (resolved via kallsyms) ---------------- */

typedef void (*clean_area_fn)(void *addr, int size);
typedef void (*flush_icache_fn)(void);

void wlanpatch_flush(volatile u32 *p)
{
    static clean_area_fn clean;
    static flush_icache_fn icache;

    if (!clean)
        clean = (clean_area_fn)kallsyms_lookup_name("cpu_v7_dcache_clean_area");
    if (!icache)
        icache = (flush_icache_fn)kallsyms_lookup_name("v7_flush_icache_all");
    if (clean)
        clean((void *)p, 4);
    if (icache)
        icache();
}

/* ---- rules: mesh-vlan-rx (ZD 10.5.1.x and SZ 5.2.2) ---------------------- *
 * Little-endian byte order.  The six words are:
 *   ldr r3,[rN,#...]   (differs by build -> two signatures)
 *   ldrh r3,[r3,#12] ; rev16 r3,r3 ; uxth r3,r3 ; cmp r3,#0x8100 ; bne <skip>
 * The bne condition byte (index 23) is masked so the window still matches
 * after the b rewrite, making rmmod able to revert.
 */
static const u8 sig_mesh_zd[24] = {
    0x18,0x31,0x94,0xe5, 0xbc,0x30,0xd3,0xe1, 0xb3,0x3f,0xbf,0xe6,
    0x73,0x30,0xff,0xe6, 0x81,0x0c,0x53,0xe3, 0x02,0x00,0x00,0x1a,
};
static const u8 sig_mesh_sz[24] = {
    0x24,0x31,0x96,0xe5, 0xbc,0x30,0xd3,0xe1, 0xb3,0x3f,0xbf,0xe6,
    0x73,0x30,0xff,0xe6, 0x81,0x0c,0x53,0xe3, 0x02,0x00,0x00,0x1a,
};
static const u8 msk_mesh[24] = {
    1,1,1,1, 1,1,1,1, 1,1,1,1,
    1,1,1,1, 1,1,1,1, 1,1,1,0,   /* index 23: bne condition byte */
};
static const struct edit edit_mesh[] = {
    { 20, 0x1a000002u, 0xea000002u },   /* bne -> b */
};

static const struct rule rules[] = {
    { "mesh-vlan-rx-zd", sig_mesh_zd, msk_mesh, sizeof(sig_mesh_zd), edit_mesh, 1 },
    { "mesh-vlan-rx-sz", sig_mesh_sz, msk_mesh, sizeof(sig_mesh_sz), edit_mesh, 1 },
};
#define N_RULES (sizeof(rules) / sizeof(rules[0]))

int init_module(void)
{
    struct mp_tally t;

    if (!wlan_base || !wlan_size)
        return -22;

    mp_apply(rules, N_RULES, wlan_base, wlan_size, &t);
    printk("wlanpatch: matched=%d written=%d already=%d failed=%d\n",
           t.matched, t.written, t.already, t.failed);

    if (t.failed) {
        mp_undo();
        return -5;
    }
    if (!(mg_start() | lw_start()) && !t.matched)
        return -19;
    return 0;
}

void cleanup_module(void)
{
    lw_stop();
    mg_stop();
    mp_revert(rules, N_RULES, wlan_base, wlan_size);
}
