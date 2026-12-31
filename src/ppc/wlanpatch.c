/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * wlanpatch.c (PowerPC) - runtime wlan.ko patcher for 2.6.32.24 PPC APs
 * (the R700 / SC8800 / ZF7781CM / ZF7782 / ZF7982 family).
 *
 * The PowerPC Atheros driver carries the same MCS/HT-cap bug as the MIPS one:
 * ieee80211_add_htcap() writes the Tx MCS Set parameters byte (MCS-set byte 12,
 * at 0xf(r31) in the frame) with the wrong bits and never sets "Tx MCS Set
 * Defined", so a 7.x root rejects the association. Three sites, one per
 * Tx-stream path:
 *     2 streams  ori r0,r0,0x10 -> 0x01  (Tx MCS Set Defined)
 *     3 streams  ori r0,r0,0x20 -> 0x01  (Tx MCS Set Defined)
 *     Rx != Tx   ori r0,r0,0x40 -> 0x02  (Tx Rx MCS Set Not Equal)
 *
 * PPC ori r0,r0,UIMM encodes as 0x60000000|UIMM, so the rewrites are
 * 0x60000010->0x60000001, 0x60000020->0x60000001, 0x60000040->0x60000002.
 * The Tx Maximum Spatial Streams field is reserved (0) unless Not Equal is
 * set; the 7.x parser rejects a byte that has it set with Not Equal clear.
 * See docs/mcs-htcap.md.
 *
 * It also carries mesh-gari (../common/mesh_gari.h), which marks gateway ARP
 * replies for a mesh AP cabled to this one. The mesh-vlan-rx fix is not included here (not yet
 * confirmed on this family).
 *
 *   insmod wlanpatch-ppc.ko wlan_base=0x... wlan_size=...
 */
#include "../common/patch_engine.h"

/* ---- 2.6.32 module parameters (same struct as the MIPS build) ------------ */

struct kernel_param {
    const char *name;
    unsigned short perm;
    unsigned short flags;
    int (*set)(const char *val, struct kernel_param *kp);
    int (*get)(char *buffer, struct kernel_param *kp);
    union { void *arg; } u;
};

extern int param_set_ulong(const char *val, struct kernel_param *kp);
extern int param_get_ulong(char *buffer, struct kernel_param *kp);
extern int printk(const char *fmt, ...);
extern unsigned long kallsyms_lookup_name(const char *name) __attribute__((weak));

/* ---- mesh-gari: sk_buff layout ------------------------------------------- */

#include "../common/mesh_layout.h"

static const struct mg_layout mg_layouts[] = {
    {   /* 2.6.32.24: 3.6 */
        .len = 0xa4, .data_len = 0xa8, .protocol = 0xba, .data = 0x108,
        .mac_header = 0xec,
        .proof = {
            { 0x814300a4u, 0 },     /* lwz r10,0xa4(r3)   len        */
            { 0x800300a8u, 0 },     /* lwz r0,0xa8(r3)    data_len   */
            { 0x80030108u, 0 },     /* lwz r0,0x108(r3)   data       */
            { 0xa01f00bau, 1 },     /* lhz r0,0xba(r31)   protocol   */
            { 0x83c400ecu, 1 },     /* lwz r30,0xec(r4)   mac_header */
            { 0x83c400ecu, 1 },
        },
    },
};

#include "../common/mesh_gari.h"

/* ---- listed-wifi: kernel offsets ----------------------------------------- */

#include "../common/listed_wifi_layout.h"

static const struct lw_layout lw_layouts[] = {
    {   /* 2.6.32.24: 9.12.3 */
        .len = 0x54, .data_len = 0x58, .data = 0xa4, .mac_header = 0x94,
        .dev = 0x18, .vlan = 0x70, .dev_port = 0x204, .mode = 0x2b0, .mode_word = 1,
        .fdb_mac = 24, .fdb_local = 30, .fdb_vlan = 32, .fdb_vlan_word = 1, .hash = 12,
        .lookup = "__br_fdb_get",
        .proof = {
            { 0x80de0054u, LW_COPY    },   /* len */
            { 0x801e0058u, LW_COPY    },   /* data_len */
            { 0x839e00a4u, LW_COPY    },   /* data */
            { 0x83830094u, LW_FINISH  },   /* mac_header */
            { 0x81230018u, LW_FINISH  },   /* dev */
            { 0xa09e0070u, LW_FINISH  },   /* vlan */
            { 0x5484053eu, LW_FINISH  },   /* its low 12 bits */
            { 0x83e90204u, LW_FINISH  },   /* dev_port */
            { 0x881f0011u, LW_FINISH  },   /* port state */
            { 0x83bf0000u, LW_FINISH  },   /* port bridge */
            { 0x807c0008u, LW_FINISH  },   /* fdb port */
            { 0x881c001eu, LW_FINISH  },   /* fdb local */
            { 0x800902b0u, LW_DELIVER },   /* port mode */
            { 0x817f0004u, LW_DELIVER },   /* port dev */
            { 0x39260018u, LW_LOOKUP  },   /* fdb address */
            { 0x8009000cu, LW_LOOKUP  },   /* hash */
        },
    },
    {   /* 2.6.32.24: 10.x */
        .len = 0xa4, .data_len = 0xa8, .data = 0x108, .mac_header = 0xec,
        .dev = 0x18, .vlan = 0xc8, .dev_port = 0x204, .mode = 0x4b4,
        .fdb_mac = 24, .fdb_local = 30, .fdb_vlan = 32, .fdb_vlan_word = 1, .hash = 12,
        .lookup = "__br_fdb_get",
        .proof = {
            { 0x80de00a4u, LW_COPY    },   /* len */
            { 0x801e00a8u, LW_COPY    },   /* data_len */
            { 0x839e0108u, LW_COPY    },   /* data */
            { 0x83e300ecu, LW_FINISH  },   /* mac_header */
            { 0x81230018u, LW_FINISH  },   /* dev */
            { 0xa0de00c8u, LW_FINISH  },   /* vlan */
            { 0x54c6053eu, LW_FINISH  },   /* its low 12 bits */
            { 0x83690204u, LW_FINISH  },   /* dev_port */
            { 0x881b0011u, LW_FINISH  },   /* port state */
            { 0x83bb0000u, LW_FINISH  },   /* port bridge */
            { 0x807c0008u, LW_FINISH  },   /* fdb port */
            { 0x881c001eu, LW_FINISH  },   /* fdb local */
            { 0x880a04b4u, LW_DELIVER },   /* port mode */
            { 0x81230004u, LW_DELIVER },   /* port dev */
            { 0x39260018u, LW_LOOKUP  },   /* fdb address */
            { 0x80c9000cu, LW_LOOKUP  },   /* hash */
        },
    },
};

#include "../common/listed_wifi.h"

/* The devices of the listed-wifi rule; the controller writes it while the module runs. */
static int lw_param_set(const char *val, struct kernel_param *kp) { (void)kp; return lw_set_devices(val); }
static int lw_param_get(char *buffer, struct kernel_param *kp) { (void)kp; return lw_get_devices(buffer); }
static const char param_name_listed_wifi[] = "listed_wifi";
static struct kernel_param __param_listed_wifi
    __attribute__((used, section("__param"), aligned(sizeof(void *)))) = {
    param_name_listed_wifi, 0600, 0, lw_param_set, lw_param_get, { 0 }
};

unsigned long wlan_base;
unsigned long wlan_size;

static const char param_name_base[] = "wlan_base";
static const char param_name_size[] = "wlan_size";

static struct kernel_param __param_wlan_base
    __attribute__((used, section("__param"), aligned(sizeof(void *)))) = {
    param_name_base, 0, 0, param_set_ulong, param_get_ulong, { (void *)&wlan_base }
};
static struct kernel_param __param_wlan_size
    __attribute__((used, section("__param"), aligned(sizeof(void *)))) = {
    param_name_size, 0, 0, param_set_ulong, param_get_ulong, { (void *)&wlan_size }
};

/* ---- PPC instruction-stream flush ---------------------------------------- *
 * Write the modified word back through the data cache and invalidate it in the
 * instruction cache: dcbst; sync; icbi; isync.
 */
void wlanpatch_flush(volatile u32 *p)
{
    __asm__ __volatile__(
        "dcbst 0,%0\n\t"
        "sync\n\t"
        "icbi 0,%0\n\t"
        "isync\n\t"
        :: "r"(p) : "memory");
}

/* ---- rule: mcs-htcap, window A (func 0x208) ------------------------------ *
 * Relocation-free window covering the 2-stream site (ori 0x10 at +16) and the
 * Rx!=Tx site (ori 0x40 at +36). The ori immediate low byte of each (indices
 * 19 and 39) is masked so the window matches whether stock or patched.
 */
static const u8 sig_mcs_a[48] = {
    0x41,0x9e,0x00,0x0c, 0x2f,0x83,0x00,0x03, 0x41,0x9e,0x02,0x18,
    0x88,0x1f,0x00,0x0f, 0x60,0x00,0x00,0x10, 0x98,0x1f,0x00,0x0f,
    0x7f,0x9c,0x18,0x00, 0x41,0x9e,0x00,0x10, 0x88,0x1f,0x00,0x0f,
    0x60,0x00,0x00,0x40, 0x98,0x1f,0x00,0x0f, 0x38,0x00,0x00,0x00,
};
static const u8 msk_mcs_a[48] = {
    1,1,1,1, 1,1,1,1, 1,1,1,1,
    1,1,1,1, 1,1,1,0, 1,1,1,1,   /* index 19: ori 0x10 immediate */
    1,1,1,1, 1,1,1,1, 1,1,1,1,
    1,1,1,0, 1,1,1,1, 1,1,1,1,   /* index 39: ori 0x40 immediate */
};
static const struct edit edit_mcs_a[] = {
    { 16, 0x60000010u, 0x60000001u },   /* 2 Tx streams: Tx MCS Set Defined */
    { 36, 0x60000040u, 0x60000002u },   /* Rx != Tx: Tx Rx MCS Set Not Equal */
};

/* ---- rule: mcs-htcap, window B (func 0x420) ------------------------------ *
 * The 3-stream site (ori 0x20 at +12), bracketed by two intra-function
 * branches (relocation-free). The ori immediate byte (index 15) is masked.
 */
static const u8 sig_mcs_b[24] = {
    0x99,0x7f,0x00,0x05, 0x4b,0xff,0xfd,0xb8, 0x88,0x1f,0x00,0x0f,
    0x60,0x00,0x00,0x20, 0x98,0x1f,0x00,0x0f, 0x4b,0xff,0xfd,0xec,
};
static const u8 msk_mcs_b[24] = {
    1,1,1,1, 1,1,1,1, 1,1,1,1,
    1,1,1,0, 1,1,1,1, 1,1,1,1,   /* index 15: ori 0x20 immediate */
};
static const struct edit edit_mcs_b[] = {
    { 12, 0x60000020u, 0x60000001u },   /* 3 Tx streams: Tx MCS Set Defined */
};

static const struct rule rules[] = {
    { "mcs-htcap-a", sig_mcs_a, msk_mcs_a, sizeof(sig_mcs_a), edit_mcs_a, 2 },
    { "mcs-htcap-b", sig_mcs_b, msk_mcs_b, sizeof(sig_mcs_b), edit_mcs_b, 1 },
};
#define N_RULES (sizeof(rules) / sizeof(rules[0]))

/* ---- rules: ft-sae (802.11r with WPA3 on 10.3.1) -------------------------- *
 * 10.3.1's driver has SAE at key management bit 0x400 and no FT/SAE at all.  Bit 0x20000, Suite B with 192 bits
 * (00-0F-AC:0C), is one that neither apmgr nor the controller sets; it becomes FT/SAE (:09).  It comes after SAE in the
 * beacon, the order the controller has in message 3 of the handshake, which a client compares.  The index is FT/PSK's
 * because ieee80211_recv_mgmt() refuses a request with a mobility domain with status 43 unless it is 3 or 4.
 * All three words or none; the beacon's last, so that no client is offered what the driver does not take yet.
 * Until the bit is set on an interface nothing differs: `iwpriv <if> ft_mdid N`, `ft 1`, `keymgtalgs 132096` (0x20400,
 * WPA3) or 132116 (0x20414, WPA2/WPA3).
 */
static const u8 sig_ft_parse_suite[] = {
    0x61, 0x39, 0x0f, 0x00, 0x60, 0x18, 0x0f, 0x00, 0x3d, 0x20, 0x0c, 0xac,
    0x3c, 0x00, 0x0e, 0xac, 0x61, 0x37, 0x0f, 0x00, 0x60, 0x16, 0x0f, 0x00,
};
static const u8 msk_ft_parse_suite[] = {
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
};
static const struct edit edit_ft_parse_suite[] = {
    { 8, 0x3d200cacu, 0x3d2009acu },   /* lis   r9,0x0cac -> 0x09ac: the selector looked for is 00-0F-AC:09 */
};
static const u8 sig_ft_parse_index[] = {
    0x4b, 0xff, 0xfd, 0x4c, 0x74, 0x0b, 0x00, 0x02, 0x41, 0x82, 0x00, 0x10,
    0x38, 0x00, 0x00, 0x0c, 0x98, 0x1d, 0x00, 0x10, 0x4b, 0xff, 0xfd, 0x38,
    0x74, 0x09, 0x00, 0x04,
};
static const u8 msk_ft_parse_index[] = {
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1,
};
static const struct edit edit_ft_parse_index[] = {
    { 12, 0x3800000cu, 0x38000004u },   /* li    r0,12 -> 4: the index of a client with it */
};
static const u8 sig_ft_beacon[] = {
    0x00, 0x0f, 0xac, 0x05, 0x00, 0x0f, 0xac, 0x06, 0x00, 0x0f, 0xac, 0x08,
    0x00, 0x0f, 0xac, 0x0c, 0x00, 0x0f, 0xac, 0x12, 0x00, 0x0f, 0xac, 0x0e,
};
static const u8 msk_ft_beacon[] = {
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1,
};
static const struct edit edit_ft_beacon[] = {
    { 12, 0x000fac0cu, 0x000fac09u },   /* bit 0x20000 advertises FT/SAE */
};
static const struct rule ft_rules[] = {
    { "ft-sae-parse-suite", sig_ft_parse_suite, msk_ft_parse_suite, sizeof(sig_ft_parse_suite), edit_ft_parse_suite, 1 },
    { "ft-sae-parse-index", sig_ft_parse_index, msk_ft_parse_index, sizeof(sig_ft_parse_index), edit_ft_parse_index, 1 },
    { "ft-sae-beacon", sig_ft_beacon, msk_ft_beacon, sizeof(sig_ft_beacon), edit_ft_beacon, 1 },
};
#define N_FT_RULES (sizeof(ft_rules) / sizeof(ft_rules[0]))

/* Each place found once, with its stock or its patched word */
static int ft_present(void)
{
    u32 i;

    for (i = 0; i < N_FT_RULES; i++) {
        const u8 *w = mp_find(&ft_rules[i], (const u8 *)wlan_base, (u32)wlan_size);
        const struct edit *e = ft_rules[i].edits;

        if (!w || (*(const volatile u32 *)(w + e->off) != e->stock && *(const volatile u32 *)(w + e->off) != e->patched))
            return 0;
    }
    return 1;
}

int init_module(void)
{
    struct mp_tally t, ft = { 0, 0, 0, 0 };

    if (!wlan_base || !wlan_size)
        return -22;

    mp_apply(rules, N_RULES, wlan_base, wlan_size, &t);
    printk("wlanpatch: matched=%d written=%d already=%d failed=%d\n",
           t.matched, t.written, t.already, t.failed);

    if (ft_present()) {
        mp_apply(ft_rules, N_FT_RULES, wlan_base, wlan_size, &ft);
        printk("wlanpatch: ft-sae matched=%d written=%d already=%d failed=%d\n",
               ft.matched, ft.written, ft.already, ft.failed);
    }

    if (t.failed || ft.failed) {
        mp_undo();
        return -5;
    }
    if (!(mg_start() | lw_start()) && !t.matched && !ft.matched)
        return -19;
    return 0;
}

void cleanup_module(void)
{
    lw_stop();
    mg_stop();
    if (ft_present())
        mp_revert(ft_rules, N_FT_RULES, wlan_base, wlan_size);
    mp_revert(rules, N_RULES, wlan_base, wlan_size);
}
