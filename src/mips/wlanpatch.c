/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * wlanpatch.c (MIPS) - runtime wlan.ko patcher for 2.6.32.24 MIPS32r2 APs.
 *
 * Carries four fixes and applies whichever the loaded firmware needs:
 *
 *   mesh-vlan-rx  The mesh RX VLAN inner-EtherType bypass (bnel -> b), the
 *                 scorpion fix found by Dan Brown (dbro/zd1200).  Absent on
 *                 builds that lack the destructive block (clean no-op).
 *
 *   mcs-htcap     ieee80211_add_htcap() writes the Tx MCS Set parameters byte
 *                 (MCS-set byte 12) with the wrong bits and never sets "Tx MCS
 *                 Set Defined", so a 7.x root rejects the association with
 *                 "Rx MCS set mismatch".  Three sites, one per Tx-stream path:
 *                   2 streams  ori 0x10 -> 0x01  (Tx MCS Set Defined)
 *                   3 streams  ori 0x20 -> 0x01  (Tx MCS Set Defined)
 *                   Rx != Tx   ori 0x40 -> 0x02  (Tx Rx MCS Set Not Equal)
 *                 The Tx Maximum Spatial Streams field is reserved (0) unless
 *                 Not Equal is set, and the 7.x parser rejects a byte that has
 *                 it set with Not Equal clear (0x05 was still denied).
 *
 *   mesh-gari     Marks gateway ARP replies for a mesh AP cabled to this one, as
 *                 rks_mesh_gari.ko does in 5.1 and later (../common/mesh_gari.h).  It
 *                 hooks the bridge and changes no driver code.
 *
 *   guest-page    Offers a guest's redirected web request to a program on the AP, on
 *                 9.12.3 (../common/guest_page.h).  It hooks a pointer of the driver
 *                 and changes no driver code.
 *
 * wlan base and size are module parameters supplied from /proc/modules:
 *
 *   insmod wlanpatch-mips.ko wlan_base=0x... wlan_size=...
 *
 * No <linux/module.h>: the 2.6.32 struct kernel_param layout is declared here
 * and wlan_fils.c supplies struct module, .modinfo and the vermagic.
 */
#include "../common/patch_engine.h"

/* ---- 2.6.32 module parameters -------------------------------------------- */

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
            { 0x8c8500a4u, 0 },     /* lw  a1,0xa4(a0)   len        */
            { 0x8cc200a8u, 0 },     /* lw  v0,0xa8(a2)   data_len   */
            { 0x8cc20108u, 0 },     /* lw  v0,0x108(a2)  data       */
            { 0x960300bau, 1 },     /* lhu v1,0xba(s0)   protocol   */
            { 0x8cb100ecu, 1 },     /* lw  s1,0xec(a1)   mac_header */
            { 0x8cb100ecu, 1 },
        },
    },
};

#include "../common/mesh_gari.h"
/* ---- listed-wifi: kernel offsets ----------------------------------------- */

#include "../common/listed_wifi_layout.h"

static const struct lw_layout lw_layouts[] = {
    {   /* 2.6.32.24: 9.12.3 */
        .len = 0x54, .data_len = 0x58, .data = 0xa0, .mac_header = 0x90,
        .dev = 0x18, .vlan = 0x70, .dev_port = 0x204, .mode = 0x2b0, .mode_word = 1,
        .fdb_mac = 24, .fdb_local = 30, .fdb_vlan = 32, .fdb_vlan_word = 1, .hash = 12,
        .lookup = "__br_fdb_get",
        .proof = {
            { 0x8e450054u, LW_COPY    },   /* len */
            { 0x8e420058u, LW_COPY    },   /* data_len */
            { 0x8e5300a0u, LW_COPY    },   /* data */
            { 0x8c930090u, LW_FINISH  },   /* mac_header */
            { 0x8c820018u, LW_FINISH  },   /* dev */
            { 0x8e250070u, LW_FINISH  },   /* vlan */
            { 0x7ca55c00u, LW_FINISH  },   /* its low 12 bits */
            { 0x8c500204u, LW_FINISH  },   /* dev_port */
            { 0x92020011u, LW_FINISH  },   /* port state */
            { 0x8e120000u, LW_FINISH  },   /* port bridge */
            { 0x8e640008u, LW_FINISH  },   /* fdb port */
            { 0x9042001eu, LW_FINISH  },   /* fdb local */
            { 0x8c4302b0u, LW_DELIVER },   /* port mode */
            { 0x8c820004u, LW_DELIVER },   /* port dev */
            { 0x25030018u, LW_LOOKUP  },   /* fdb address */
            { 0x8c430004u, LW_LOOKUP  },   /* hash: 12 + 4 * index */
        },
    },
    {   /* 2.6.32.24: 9.12.3 on T300 and ZF7321 */
        .len = 0x54, .data_len = 0x58, .data = 0xa0, .mac_header = 0x90,
        .dev = 0x18, .vlan = 0x70, .dev_port = 0x204, .mode = 0x2b0, .mode_word = 1,
        .fdb_mac = 24, .fdb_local = 30, .fdb_vlan = 32, .fdb_vlan_word = 1, .hash = 12,
        .lookup = "__br_fdb_get",
        .proof = {
            { 0x8e450054u, LW_COPY    },   /* len */
            { 0x8e420058u, LW_COPY    },   /* data_len */
            { 0x8e5300a0u, LW_COPY    },   /* data */
            { 0x8c930090u, LW_FINISH  },   /* mac_header */
            { 0x8c820018u, LW_FINISH  },   /* dev */
            { 0x8e250070u, LW_FINISH  },   /* vlan */
            { 0x7ca55c00u, LW_FINISH  },   /* its low 12 bits */
            { 0x8c500204u, LW_FINISH  },   /* dev_port */
            { 0x92020011u, LW_FINISH  },   /* port state */
            { 0x8e120000u, LW_FINISH  },   /* port bridge */
            { 0x8e640008u, LW_FINISH  },   /* fdb port */
            { 0x9042001eu, LW_FINISH  },   /* fdb local */
            { 0x8c4302b0u, LW_DELIVER },   /* port mode */
            { 0x8c820004u, LW_DELIVER },   /* port dev */
            { 0x25030018u, LW_LOOKUP  },   /* fdb address */
            { 0x8c480004u, LW_LOOKUP  },   /* hash: 12 + 4 * index */
        },
    },
    {   /* 2.6.32.24: 9.12.3 on H500 */
        .len = 0x54, .data_len = 0x58, .data = 0xa8, .mac_header = 0x98,
        .dev = 0x18, .vlan = 0x78, .dev_port = 0x204, .mode = 0x2b0, .mode_word = 1,
        .fdb_mac = 24, .fdb_local = 30, .fdb_vlan = 32, .fdb_vlan_word = 1, .hash = 12,
        .lookup = "__br_fdb_get",
        .proof = {
            { 0x8e450054u, LW_COPY    },   /* len */
            { 0x8e420058u, LW_COPY    },   /* data_len */
            { 0x8e5300a8u, LW_COPY    },   /* data */
            { 0x8c930098u, LW_FINISH  },   /* mac_header */
            { 0x8c820018u, LW_FINISH  },   /* dev */
            { 0x8e250078u, LW_FINISH  },   /* vlan */
            { 0x7ca55c00u, LW_FINISH  },   /* its low 12 bits */
            { 0x8c500204u, LW_FINISH  },   /* dev_port */
            { 0x92020011u, LW_FINISH  },   /* port state */
            { 0x8e120000u, LW_FINISH  },   /* port bridge */
            { 0x8e640008u, LW_FINISH  },   /* fdb port */
            { 0x9042001eu, LW_FINISH  },   /* fdb local */
            { 0x8c4302b0u, LW_DELIVER },   /* port mode */
            { 0x8c820004u, LW_DELIVER },   /* port dev */
            { 0x25030018u, LW_LOOKUP  },   /* fdb address */
            { 0x8c480004u, LW_LOOKUP  },   /* hash: 12 + 4 * index */
        },
    },
    {   /* 2.6.32.24: 10.x */
        .len = 0xa4, .data_len = 0xa8, .data = 0x108, .mac_header = 0xec,
        .dev = 0x18, .vlan = 0xc8, .dev_port = 0x204, .mode = 0x4b4,
        .fdb_mac = 24, .fdb_local = 30, .fdb_vlan = 32, .fdb_vlan_word = 1, .hash = 12,
        .lookup = "__br_fdb_get_no_check_dst_brport",
        .proof = {
            { 0x8e4500a4u, LW_COPY    },   /* len */
            { 0x8e4200a8u, LW_COPY    },   /* data_len */
            { 0x8e530108u, LW_COPY    },   /* data */
            { 0x8c9100ecu, LW_FINISH  },   /* mac_header */
            { 0x8c820018u, LW_FINISH  },   /* dev */
            { 0x8e0700c8u, LW_FINISH  },   /* vlan */
            { 0x7ce75c00u, LW_FINISH  },   /* its low 12 bits */
            { 0x8c550204u, LW_FINISH  },   /* dev_port */
            { 0x92a20011u, LW_FINISH  },   /* port state */
            { 0x8eb20000u, LW_FINISH  },   /* port bridge */
            { 0x8e640008u, LW_FINISH  },   /* fdb port */
            { 0x9042001eu, LW_FINISH  },   /* fdb local */
            { 0x922204b4u, LW_DELIVER },   /* port mode */
            { 0x8e220004u, LW_DELIVER },   /* port dev */
            { 0x25030018u, LW_LOOKUP  },   /* fdb address */
            { 0x8c480004u, LW_LOOKUP  },   /* hash: 12 + 4 * index */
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
#include "../common/guest_page.h"

unsigned long wlan_base;
unsigned long wlan_size;
unsigned long guest_page = 1;   /* 0 leaves the guest page out: the hook says so to an AP that did not stay up with it */
unsigned long sae;              /* opt-in: WPA3-SAE pass-through (default off) */

extern int param_set_int(const char *val, struct kernel_param *kp);
extern int param_get_int(char *buffer, struct kernel_param *kp);

static const char param_name_base[] = "wlan_base";
static const char param_name_size[] = "wlan_size";
static const char param_name_sae[] = "sae";
static const char param_name_guest[] = "guest_page";

static struct kernel_param __param_wlan_base
    __attribute__((used, section("__param"), aligned(sizeof(void *)))) = {
    param_name_base, 0, 0, param_set_ulong, param_get_ulong, { (void *)&wlan_base }
};
static struct kernel_param __param_wlan_size
    __attribute__((used, section("__param"), aligned(sizeof(void *)))) = {
    param_name_size, 0, 0, param_set_ulong, param_get_ulong, { (void *)&wlan_size }
};
static struct kernel_param __param_sae
    __attribute__((used, section("__param"), aligned(sizeof(void *)))) = {
    param_name_sae, 0, 0, param_set_ulong, param_get_ulong, { (void *)&sae }
};
static struct kernel_param __param_guest_page
    __attribute__((used, section("__param"), aligned(sizeof(void *)))) = {
    param_name_guest, 0, 0, param_set_ulong, param_get_ulong, { (void *)&guest_page }
};

/* ---- MIPS instruction-stream flush --------------------------------------- */

void wlanpatch_flush(volatile u32 *p)
{
    __asm__ __volatile__("synci 0(%0)" :: "r"(p) : "memory");
}

/* ---- rules: mesh-vlan-rx (3.x/ZD and SZ 5.2.2.0.2132) --------------------- */
/*
 * 64-byte signature of the catalog rule ap_11n_scorpion_mesh_vlan_rx.  The
 * branch displacement (bytes 22-23) and two relocated HI16/LO16 halves (34-35,
 * 42-43) are masked; the exact stock word 0x5462000b is verified at the edit.
 * This rewrite changes three bytes of the word, so the signature no longer
 * matches afterwards: rmmod cannot revert it, a reboot reloads stock.
 *
 * SZ 5.2.2.0.2132 has the same block with skb->data at 0x114 instead of 0x108
 * (the two lw words at +24 and +28), so two signatures are tried.  5.2.2.0.2122
 * has no such block.
 */
static const u8 sig_mesh[64] = {
    0x90,0x42,0x00,0x0c, 0x90,0x63,0x00,0x0d,
    0x00,0x02,0x12,0x00, 0x00,0x62,0x18,0x25,
    0x34,0x02,0x81,0x00, 0x54,0x62,0x00,0x00,
    0x8e,0xa2,0x01,0x08, 0x8e,0xa5,0x01,0x08,
    0x3c,0x02,0x00,0x00, 0x24,0x06,0x00,0x10,
    0x24,0x42,0x00,0x00, 0x00,0x40,0xf8,0x09,
    0x24,0xa4,0x00,0x02, 0x24,0x05,0x00,0x02,
    0x02,0x00,0xf8,0x09, 0x02,0xa0,0x20,0x21,
};
static const u8 sig_mesh_sz[64] = {
    0x90,0x42,0x00,0x0c, 0x90,0x63,0x00,0x0d,
    0x00,0x02,0x12,0x00, 0x00,0x62,0x18,0x25,
    0x34,0x02,0x81,0x00, 0x54,0x62,0x00,0x00,
    0x8e,0xa2,0x01,0x14, 0x8e,0xa5,0x01,0x14,
    0x3c,0x02,0x00,0x00, 0x24,0x06,0x00,0x10,
    0x24,0x42,0x00,0x00, 0x00,0x40,0xf8,0x09,
    0x24,0xa4,0x00,0x02, 0x24,0x05,0x00,0x02,
    0x02,0x00,0xf8,0x09, 0x02,0xa0,0x20,0x21,
};
static const u8 msk_mesh[64] = {
    1,1,1,1, 1,1,1,1,
    1,1,1,1, 1,1,1,1,
    1,1,1,1, 1,1,0,0,
    1,1,1,1, 1,1,1,1,
    1,1,0,0, 1,1,1,1,
    1,1,0,0, 1,1,1,1,
    1,1,1,1, 1,1,1,1,
    1,1,1,1, 1,1,1,1,
};
static const struct edit edit_mesh[] = {
    { 20, 0x5462000bu, 0x1000000bu },   /* bnel -> b */
};

/* ---- rule: mcs-htcap, window A (0x1b0) ----------------------------------- */
/*
 * Relocation-free window covering the 2-stream site (ori 0x10 at +32) and the
 * Rx!=Tx site (ori 0x40 at +52).  The immediate low byte of each ori (indices
 * 35, 55) is masked so the window matches whether stock or patched, making the
 * edits revertible on rmmod.
 */
static const u8 sig_mcs_a[64] = {
    0x2c,0x42,0x00,0x02, 0x14,0x40,0x00,0x08,
    0x24,0x02,0x00,0x02, 0x10,0x62,0x00,0x03,
    0x24,0x02,0x00,0x03, 0x10,0x62,0x00,0x98,
    0x00,0x00,0x00,0x00, 0x92,0x02,0x00,0x0f,
    0x34,0x42,0x00,0x10, 0xa2,0x02,0x00,0x0f,
    0x12,0x63,0x00,0x04, 0x00,0x00,0x00,0x00,
    0x92,0x02,0x00,0x0f, 0x34,0x42,0x00,0x40,
    0xa2,0x02,0x00,0x0f, 0xa2,0x00,0x00,0x13,
};
static const u8 msk_mcs_a[64] = {
    1,1,1,1, 1,1,1,1,
    1,1,1,1, 1,1,1,1,
    1,1,1,1, 1,1,1,1,
    1,1,1,1, 1,1,1,1,
    1,1,1,0, 1,1,1,1,   /* index 35: ori 0x10 immediate */
    1,1,1,1, 1,1,1,1,
    1,1,1,1, 1,1,1,0,   /* index 55: ori 0x40 immediate */
    1,1,1,1, 1,1,1,1,
};
static const struct edit edit_mcs_a[] = {
    { 32, 0x34420010u, 0x34420001u },   /* 2 Tx streams: Tx MCS Set Defined */
    { 52, 0x34420040u, 0x34420002u },   /* Rx != Tx: Tx Rx MCS Set Not Equal */
};

/* ---- rule: mcs-htcap, window B (0x428) ----------------------------------- */
/*
 * The 3-stream site (ori 0x20 at +8); its store sits in the delay slot of a
 * jump, so the window spans two R_MIPS_26 jumps (indices 12-15 and 24-27,
 * masked) and the ori immediate byte (index 11, masked for revert).
 */
static const u8 sig_mcs_b[28] = {
    0xa2,0x05,0x00,0x05, 0x92,0x02,0x00,0x0f,
    0x34,0x42,0x00,0x20, 0x08,0x00,0x00,0x76,
    0xa2,0x02,0x00,0x0f, 0x00,0x00,0x18,0x21,
    0x08,0x00,0x00,0x5b,
};
static const u8 msk_mcs_b[28] = {
    1,1,1,1, 1,1,1,1,
    1,1,1,0, 0,0,0,0,   /* index 11: ori 0x20 immediate; 12-15: j (reloc) */
    1,1,1,1, 1,1,1,1,
    0,0,0,0,            /* 24-27: j (reloc) */
};
static const struct edit edit_mcs_b[] = {
    { 8, 0x34420020u, 0x34420001u },    /* 3 Tx streams: Tx MCS Set Defined */
};

/* ---- code: ft-sae -------------------------------------------------------- */
/*
 * What the driver's RSN code calls once the ft-sae rules (below) are in: FT/SAE,
 * 00-0F-AC:09, as key management bit 0x800, the bit 10.5.1's driver has for it.
 * Without that bit set on a BSS each routine does what the words it replaces did.
 * A routine changes nothing but the registers named and $at.
 *
 * ft_sae_beacon_*   the RSN element's builder, at the selector of bit 0x100.
 *     in: a0 where the selector goes, a1 the selector, s1 the count of
 *     selectors, s0 the end of the element, the BSS in s2 (10.1.2) or s3
 *     (9.12.3).  Copies the selector in the place of memcpy(); with 0x800 it
 *     adds 00-0F-AC:09 behind it.  9.12.3's also counts the first selector.
 * ft_sae_parse_*    ieee80211_parse_rsn(), at the comparisons with :05, :08 (the
 *     driver's :06) and :04.  10.1.2: the suite in v1, answer a bit number in a2;
 *     9.12.3: the suite in v0, answer a bit in v1.  :09 is bit 0x800 on a BSS that
 *     has it, else unknown as before.  The driver keeps the client's key
 *     management as an index and refuses (status 43) a request with a mobility
 *     domain unless that is 3 or 4, FT/802.1X or FT/PSK.  No index belongs to
 *     0x800, so 4 is stored here; the driver stores another only for a suite of
 *     its own that the BSS allows too.
 */
__asm__(
"   .text\n"
"   .align 2\n"
"   .set push\n"
"   .set noreorder\n"
"   .set noat\n"
"   .macro ft_sae_selectors bss, keys\n"
"   lbu   $1, 0($5)\n"
"   sb    $1, 0($4)\n"
"   lbu   $1, 1($5)\n"
"   sb    $1, 1($4)\n"
"   lbu   $1, 2($5)\n"
"   sb    $1, 2($4)\n"
"   lbu   $1, 3($5)\n"
"   sb    $1, 3($4)\n"
"   lhu   $1, \\keys(\\bss)\n"
"   andi  $1, $1, 0x800\n"
"   beq   $1, $0, 1f\n"
"   nop\n"
"   lbu   $1, 0($17)\n"
"   addiu $1, $1, 1\n"
"   sb    $1, 0($17)\n"
"   sb    $0, 4($4)\n"
"   addiu $1, $0, 0x0f\n"
"   sb    $1, 5($4)\n"
"   addiu $1, $0, 0xac\n"
"   sb    $1, 6($4)\n"
"   addiu $1, $0, 9\n"
"   sb    $1, 7($4)\n"
"   jr    $31\n"
"   addiu $16, $16, 4\n"
"1: jr    $31\n"
"   nop\n"
"   .endm\n"
"ft_sae_beacon_1012:\n"
"   ft_sae_selectors $18, 220\n"
"ft_sae_beacon_9123:\n"
"   lbu   $1, 0($17)\n"
"   addiu $1, $1, 1\n"
"   sb    $1, 0($17)\n"
"   ft_sae_selectors $19, 212\n"
"ft_sae_parse_1012:\n"
"   beq   $3, $21, 1f\n"
"   addiu $6, $0, 7\n"
"   beq   $3, $19, 1f\n"
"   addiu $6, $0, 8\n"
"   beq   $3, $18, 1f\n"
"   addiu $6, $0, 4\n"
"   lui   $1, 0x09ac\n"
"   ori   $1, $1, 0x0f00\n"
"   bne   $3, $1, 1f\n"
"   addu  $6, $0, $0\n"
"   lhu   $1, 12($20)\n"
"   andi  $1, $1, 0x800\n"
"   beq   $1, $0, 1f\n"
"   addiu $1, $0, 4\n"
"   sb    $1, 14($20)\n"
"   addiu $6, $0, 11\n"
"1: jr    $31\n"
"   nop\n"
"ft_sae_parse_9123:\n"
"   beq   $2, $15, 1f\n"
"   addiu $3, $0, 0x80\n"
"   beq   $2, $16, 1f\n"
"   addiu $3, $0, 0x100\n"
"   beq   $2, $17, 1f\n"
"   addiu $3, $0, 0x10\n"
"   lui   $1, 0x09ac\n"
"   ori   $1, $1, 0x0f00\n"
"   bne   $2, $1, 1f\n"
"   addiu $3, $0, 1\n"
"   lhu   $1, 12($19)\n"
"   andi  $1, $1, 0x800\n"
"   beq   $1, $0, 1f\n"
"   addiu $1, $0, 4\n"
"   sb    $1, 14($19)\n"
"   addiu $3, $0, 0x800\n"
"1: jr    $31\n"
"   nop\n"
"   .set pop\n"
);
extern const u8 ft_sae_beacon_1012[], ft_sae_beacon_9123[], ft_sae_parse_1012[], ft_sae_parse_9123[];

/* No interrupt between two words of one place.  These kernels run one CPU and are
 * not preemptible (vermagic), so then nothing runs the driver's code half written. */
static u32 ft_irq_off(void)
{
    u32 status;
    __asm__ __volatile__(".set push\n.set noreorder\n di %0\n ehb\n.set pop" : "=r"(status) :: "memory");
    return status;
}
static void ft_irq_back(u32 status)
{
    if (status & 1)
        __asm__ __volatile__(".set push\n.set noreorder\n ei\n ehb\n.set pop" ::: "memory");
}

/* ---- rules: sae-passthrough (WPA3-SAE on 10.1.2 / 200.7 MIPS) ------------- */
/*
 * Seven edits across three sites turn a 10.1.2-era MIPS wlan.ko, which has no
 * SAE support, into one that lets the LWAPP controller run WPA3-SAE (the
 * controller is the authenticator; the AP only forwards, advertises and
 * accepts).  See docs/sae-passthrough.md.  All three stages are proven in
 * emulation over the real driver bytes (tests/sae-passthrough/).
 *
 *   stage a  receive path: route Authentication alg 3 (SAE) to the same
 *            forward label open/FT use, instead of counting-and-dropping it.
 *            Five one-word edits in a 24-byte window.  The window is
 *            byte-identical across the MIPS builds except the ni register in
 *            its first word (s2 on scorpion/11ac-wasp/Unleashed-200.7, s1 on
 *            wasp); that word doubles as the build discriminator and as the
 *            associd load injected into the branch delay slot, so exactly one
 *            of the two variants matches a given build.
 *   stage b  rodata: the key-mgmt-bit-0x100 AKM selector the beacon/probe RSN
 *            IE builder emits, 00-0F-AC:06 -> 00-0F-AC:08.  The edited word has
 *            a single reader (ieee80211_setup_rsn_ie); the second 00-0F-AC:06
 *            in .rodata (the group-management-cipher suite) is a different word
 *            and is untouched.  A WLAN that does not set bit 0x100 is unchanged.
 *   stage c  ieee80211_parse_rsn: the lone compare constant that recognises an
 *            incoming AKM 00-0F-AC:06 is repointed to 00-0F-AC:08, so a client's
 *            SAE suite maps to the internal key-mgmt index (bit 0x100) the
 *            controller allows.  WPA2-PSK association is unaffected.
 *
 * Opt-in via the `sae` module parameter and applied all-or-nothing: on a
 * matching build, either all seven edits land or none do.  Inert on every
 * other build (no site matches) and with sae=0 (not attempted at all).
 * rmmod puts the seven stock words back.
 *
 * ZoneDirector 9.12.3 (the zf7762 image, the same wlan.ko as zf7363/zf7343) has
 * the same three sites in another form, so it has a receive rule and a parse
 * rule of its own.  Stages a and c are paired by build: nothing is written
 * unless the one receive site and the one parse site found belong together.
 *
 * With the seven in, ft-sae adds FT/SAE for 802.11r at key management bit 0x800.
 */

/* stage a - the 24-byte Authentication-dispatch window, ni = s2 variant
 * (scorpion, 11ac-wasp, Unleashed-200.7 R600).  Window starts at the stock
 * `lhu v0,0x46(s2)` that precedes the discard block. */
static const u8 sig_sae_recv_s2[24] = {
    0x96,0x42,0x00,0x46,    /* lhu  v0,0x46(s2)   (discriminator + injected load) */
    0x7c,0x42,0x05,0x80,    /* ext  v0,v0,0x16,1  "[AUTH] alg=%u" discard setup    */
    0x50,0x40,0x00,0x19,    /* beql v0,zero,...                                    */
    0x8e,0x02,0x01,0xcc,    /* lw   v0,0x1cc(s0)                                   */
    0x56,0x60,0x00,0x04,    /* bnel s3,zero,...                                    */
    0x24,0x02,0x00,0x01,    /* addiu v0,zero,1                                     */
};
static const u8 sig_sae_recv_s1[24] = {
    0x96,0x22,0x00,0x46,    /* lhu  v0,0x46(s1)   (wasp: ZF7372 family)            */
    0x7c,0x42,0x05,0x80,
    0x50,0x40,0x00,0x19,
    0x8e,0x02,0x01,0xcc,
    0x56,0x60,0x00,0x04,
    0x24,0x02,0x00,0x01,
};
static const u8 msk_sae_recv[24] = {
    1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1,
};
/* Edits at window offset +4..+0x14 (block+0x00..block+0x10).  The forward and
 * count-tail branch displacements are relative to the block, so constant across
 * builds; only the injected associd load (+0xc) carries the per-build ni.
 *
 * The branch tests s3 (register 19), which holds the algorithm on every one of
 * these builds: the stock `bnel s3,zero` two words on is the driver's own test
 * of it.  v1 (register 3) holds the sequence number here; the first module
 * wrote 0x5062001c, `beql v1,v0`, and so forwarded nothing on the ZF7372 (SAE
 * Commit is sequence 1, Confirm 2) while counting every SAE frame.
 *
 * The words are written one at a time and the receive path can run in between.
 * After each prefix of the five writes every frame still ends at the hand-up
 * call or at the count-and-drop exit (tests/sae-passthrough runs each prefix),
 * so neither loading nor unloading needs the receive path stopped.  With four of
 * the five in place a dropped frame leaves the counter at 2 instead of one
 * higher (the word that reloads it is not there yet): a statistic only. */
static const struct edit edit_sae_recv_s2[] = {
    {  4, 0x7c420580u, 0x24020003u },   /* li   v0,3                              */
    {  8, 0x50400019u, 0x5262001cu },   /* beql s3,v0,<forward>  (s3 = algorithm)  */
    { 12, 0x8e0201ccu, 0x96420046u },   /* lhu  v0,0x46(s2)  (delay slot: associd)*/
    { 16, 0x56600004u, 0x10000017u },   /* b    <count-and-drop tail>             */
    { 20, 0x24020001u, 0x8e0201ccu },   /* lw   v0,0x1cc(s0) (delay slot: counter)*/
};
static const struct edit edit_sae_recv_s1[] = {
    {  4, 0x7c420580u, 0x24020003u },
    {  8, 0x50400019u, 0x5262001cu },
    { 12, 0x8e0201ccu, 0x96220046u },   /* lhu  v0,0x46(s1)                       */
    { 16, 0x56600004u, 0x10000017u },
    { 20, 0x24020001u, 0x8e0201ccu },
};

/* stage b - the RSN AKM selector table in .rodata: 00 0F AC 06 ... 00 0F AC 01.
 * Edit the first entry (the key-mgmt-bit-0x100 slot) 06 -> 08. */
static const u8 sig_sae_rodata[24] = {
    0x00,0x0f,0xac,0x06, 0x00,0x0f,0xac,0x05, 0x00,0x0f,0xac,0x04,
    0x00,0x0f,0xac,0x03, 0x00,0x0f,0xac,0x02, 0x00,0x0f,0xac,0x01,
};
static const u8 msk_sae_rodata[24] = {
    1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1,
};
static const struct edit edit_sae_rodata[] = {
    { 0, 0x000fac06u, 0x000fac08u },    /* bit 0x100 advertises SAE               */
};

/* stage c - the AKM accept constants in ieee80211_parse_rsn.  Repoint the one
 * that builds the 00-0F-AC:06 compare word (lui v0,0x6ac) to 0x8ac (:08). */
static const u8 sig_sae_parse[28] = {
    0x3c,0x02,0x05,0xac, 0x3c,0x03,0x03,0xac, 0x34,0x55,0x0f,0x00,
    0x3c,0x02,0x06,0xac, 0x24,0xac,0x00,0x02, 0x34,0x53,0x0f,0x00,
    0x3c,0x02,0x04,0xac,
};
static const u8 msk_sae_parse[28] = {
    1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1,
};
static const struct edit edit_sae_parse[] = {
    { 12, 0x3c0206acu, 0x3c0208acu },   /* lui v0,0x6ac -> lui v0,0x8ac           */
};

/* stage a, 9.12.3 - the start of the "AUTH frame, alg=%u" discard block in
 * ieee80211_input.  Here the algorithm is in v1 (register 3), the node in s3,
 * the counter is vap+0x387c (s0) and open/FT reach the forward label with
 * v0 = lhu 0x42(s3), the association id.  Five words without relocations,
 * entered only by falling through. */
static const u8 sig_sae_recv_9123[24] = {
    0x8e,0x02,0x38,0x10,    /* lw   v0,0x3810(s0)   the driver's debug word       */
    0x7c,0x42,0x05,0x80,    /* ext  v0,v0,0x16,1                                  */
    0x10,0x40,0x00,0x11,    /* beqz v0,<count>                                    */
    0x00,0x00,0x00,0x00,    /* nop                                                */
    0x14,0x60,0x00,0x40,    /* bnez v1,...          (v1 = algorithm)              */
    0x24,0x02,0x00,0x01,    /* addiu v0,zero,1                                    */
};
static const u8 msk_sae_recv_9123[24] = {
    1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1,
};
/*
 * Listed, and so written, in the order block+0x10, +0x08, +0x00, +0x04, +0x0c,
 * and put back in the reverse order.  The receive path can run between two
 * writes; after each prefix no branch stands in a delay slot and every frame
 * still ends at the hand-up call or at the count-and-drop exit:
 *   1  the bnez is gone: a dropped frame's debug line reads as for alg 0
 *   2  the beqz is gone: that line is printed with debugging off too
 *   3  v0 = 3 is read as a debug word that nothing tests any more
 *   4  other algorithms are counted at once; SAE is still printed and counted
 *   5  SAE is handed up
 */
static const struct edit edit_sae_recv_9123[] = {
    { 16, 0x14600040u, 0x00000000u },   /* nop               (delay slot of b)      */
    {  8, 0x10400011u, 0x96620042u },   /* lhu  v0,0x42(s3)  (delay slot: associd)  */
    {  0, 0x8e023810u, 0x24020003u },   /* li   v0,3                                */
    {  4, 0x7c420580u, 0x14620012u },   /* bne  v1,v0,<count>  (v1 = algorithm)     */
    { 12, 0x00000000u, 0x1000ffa3u },   /* b    <forward>                           */
};

/* stage c, 9.12.3 - ieee80211_parse_rsn builds its 00-0F-AC:06 compare word
 * from a lui v1,0x6ac here (register and order differ from 10.1.2). */
static const u8 sig_sae_parse_9123[28] = {
    0x3c,0x02,0x05,0xac, 0x3c,0x03,0x06,0xac, 0x34,0x4f,0x0f,0x00,
    0x3c,0x02,0x04,0xac, 0x3c,0x04,0x03,0xac, 0x24,0xab,0x00,0x02,
    0x34,0x70,0x0f,0x00,
};
static const u8 msk_sae_parse_9123[28] = {
    1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1,
};
static const struct edit edit_sae_parse_9123[] = {
    { 4, 0x3c0306acu, 0x3c0308acu },    /* lui v1,0x6ac -> lui v1,0x8ac           */
};

/* The receive variants of a build are alternatives; rodata is common to all
 * builds and one receive and one parse rule of the same build are mandatory.
 * Grouped so sae_apply() can enforce "exactly one recv + rodata + parse, or
 * nothing". */
static const struct rule sae_recv[] = {
    { "sae-recv", sig_sae_recv_s2, msk_sae_recv, sizeof(sig_sae_recv_s2), edit_sae_recv_s2, 5 },
    { "sae-recv", sig_sae_recv_s1, msk_sae_recv, sizeof(sig_sae_recv_s1), edit_sae_recv_s1, 5 },
};
static const struct rule sae_rodata =
    { "sae-rodata", sig_sae_rodata, msk_sae_rodata, sizeof(sig_sae_rodata), edit_sae_rodata, 1 };
static const struct rule sae_parse =
    { "sae-parse", sig_sae_parse, msk_sae_parse, sizeof(sig_sae_parse), edit_sae_parse, 1 };
static const struct rule sae_recv_9123 =
    { "sae-recv-9123", sig_sae_recv_9123, msk_sae_recv_9123, sizeof(sig_sae_recv_9123), edit_sae_recv_9123, 5 };
static const struct rule sae_parse_9123 =
    { "sae-parse-9123", sig_sae_parse_9123, msk_sae_parse_9123, sizeof(sig_sae_parse_9123), edit_sae_parse_9123, 1 };

/* stage c, Unleashed 200.7 - ieee80211_parse_rsn carries FILS suites (:11, :10,
 * :0f, :0e) around :06.  00-0F-AC:08 falls between the binary-search pivots
 * 0x05ac0f01 and 0x0fac0f01, straight to the t9 (:06 -> bit 0x100) compare. */
static const u8 sig_sae_parse_2007[28] = {
    0x3c,0x02,0x11,0xac, 0x3c,0x03,0x05,0xac, 0x34,0x5e,0x0f,0x00,
    0x3c,0x02,0x06,0xac, 0x3c,0x10,0x0f,0xac, 0x34,0x59,0x0f,0x00,
    0x3c,0x02,0x0e,0xac,
};
static const u8 msk_sae_parse_2007[28] = {
    1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1,
};
static const struct edit edit_sae_parse_2007[] = {
    { 12, 0x3c0206acu, 0x3c0208acu },   /* lui v0,0x6ac -> lui v0,0x8ac           */
};
static const struct rule sae_parse_2007 =
    { "sae-parse-2007", sig_sae_parse_2007, msk_sae_parse_2007, sizeof(sig_sae_parse_2007), edit_sae_parse_2007, 1 };

/* ft-sae, Unleashed 200.7 - repurposes FILS-SHA256 (00-0F-AC:0E, bit 0x400,
 * right after 0x100 in setup_rsn_ie) to FT/SAE (:09) with index 4 (FT/PSK). */
static const u8 sig_ft_rodata_2007[16] = {
    0x00,0x0f,0xac,0x11, 0x00,0x0f,0xac,0x10, 0x00,0x0f,0xac,0x0f,
    0x00,0x0f,0xac,0x0e,
};
static const u8 msk_ft_rodata_2007[16] = {
    1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1,
};
static const struct edit edit_ft_rodata_2007[] = {
    { 12, 0x000fac0eu, 0x000fac09u },   /* bit 0x400 advertises FT/SAE            */
};
static const u8 sig_ft_parse_2007[24] = {
    0x3c,0x10,0x0f,0xac, 0x34,0x59,0x0f,0x00, 0x3c,0x02,0x0e,0xac,
    0x3c,0x0f,0x02,0xac, 0x34,0x58,0x0f,0x00, 0x3c,0x02,0x03,0xac,
};
static const u8 msk_ft_parse_2007[24] = {
    1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1,
};
static const struct edit edit_ft_parse_2007[] = {
    { 8, 0x3c020eacu, 0x3c0209acu },    /* lui v0,0xeac -> lui v0,0x9ac           */
};
static const u8 sig_ft_idx_2007[32] = {
    0x30,0xc2,0x04,0x00, 0x08,0x00,0x00,0x00, 0x24,0x02,0x00,0x06,
    0x50,0x40,0x00,0x03, 0x30,0xc2,0x08,0x00, 0x08,0x00,0x00,0x00,
    0x24,0x02,0x00,0x0e, 0x50,0x40,0x00,0x03,
};
static const u8 msk_ft_idx_2007[32] = {
    1,1,1,1, 0,0,0,0, 1,1,1,1, 1,1,1,1,
    1,1,1,1, 0,0,0,0, 1,1,1,1, 1,1,1,1,
};
static const struct edit edit_ft_idx_2007[] = {
    { 24, 0x2402000eu, 0x24020004u },   /* li v0,14 -> li v0,4 (FT/PSK index)     */
};

/*
 * ft-sae: 802.11r for WPA3.  Two places call the module's code above; the first
 * two words of each rule's edits load its address (their low halves are filled in
 * at load), and the rest call it and leave out what it does itself.
 *   beacon  the selector of bit 0x100: 10.1.2 loads memcpy()'s address right
 *           there; 9.12.3 has it in a register, so the count goes into the code.
 *   parse   the comparisons with :05, :06 (now :08) and :04.
 */
static const u8 sig_ft_beacon[56] = {
    0x30,0x42,0x01,0x00, 0x50,0x40,0x00,0x0d, 0x96,0x42,0x00,0xe0,
    0x92,0x22,0x00,0x00,    /* lbu   v0,0(s1)                                     */
    0x3c,0x05,0x00,0x00, 0x24,0x06,0x00,0x04, 0x24,0xa5,0x00,0x00,
    0x24,0x42,0x00,0x01, 0x02,0x00,0x20,0x21, 0xa2,0x22,0x00,0x00,
    0x3c,0x02,0x00,0x00,    /* lui   v0,%hi(memcpy)                               */
    0x24,0x42,0x00,0x00,    /* addiu v0,v0,%lo(memcpy)                            */
    0x00,0x40,0xf8,0x09, 0x26,0x10,0x00,0x04,
};
static const u8 msk_ft_beacon[56] = {
    1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,0,0, 1,1,1,1, 1,1,0,0,
    1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,0,0, 1,1,0,0, 1,1,1,1, 1,1,1,1,
};
static const struct edit edit_ft_beacon[] = {
    { 40, 0x3c020000u, 0x3c020000u },   /* lui   v0,%hi(ft_sae_beacon_1012)        */
    { 44, 0x24420000u, 0x24420000u },   /* addiu v0,v0,%lo(ft_sae_beacon_1012)     */
};
static const u8 sig_ft_parse[32] = {
    0x10,0x75,0x00,0x06, 0x24,0x06,0x00,0x07, 0x10,0x73,0x00,0x04, 0x24,0x06,0x00,0x08,
    0x10,0x72,0x00,0x02, 0x24,0x06,0x00,0x04, 0x00,0x00,0x30,0x21, 0x00,0xce,0x10,0x04,
};
static const u8 msk_ft_parse[32] = {
    1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1,
};
static const struct edit edit_ft_parse[] = {
    {  0, 0x10750006u, 0x3c020000u },   /* lui   v0,%hi(ft_sae_parse_1012)         */
    {  4, 0x24060007u, 0x24420000u },   /* addiu v0,v0,%lo(ft_sae_parse_1012)      */
    {  8, 0x10730004u, 0x0040f809u },   /* jalr  v0                                */
    { 12, 0x24060008u, 0x00000000u },   /* nop                                     */
    { 16, 0x10720002u, 0x10000002u },   /* b     past the "unknown" word           */
    { 20, 0x24060004u, 0x00000000u },   /* nop                                     */
};
static const u8 sig_ft_beacon_9123[44] = {
    0x08,0x00,0x00,0x00, 0x26,0x12,0x00,0x08,   /* j; addiu s2,s0,8: end of the block before */
    0x92,0x22,0x00,0x00, 0x02,0x00,0x20,0x21, 0x24,0x42,0x00,0x01, 0x24,0xa5,0x00,0x00,
    0xa2,0x22,0x00,0x00, 0x02,0x80,0xf8,0x09, 0x24,0x06,0x00,0x04, 0x08,0x00,0x00,0x00,
    0x26,0x10,0x00,0x04,
};
static const u8 msk_ft_beacon_9123[44] = {
    0,0,0,0, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,0,0,
    1,1,1,1, 1,1,1,1, 1,1,1,1, 0,0,0,0, 1,1,1,1,
};
static const struct edit edit_ft_beacon_9123[] = {
    {  8, 0x92220000u, 0x3c020000u },   /* lui   v0,%hi(ft_sae_beacon_9123)        */
    { 16, 0x24420001u, 0x24420000u },   /* addiu v0,v0,%lo(ft_sae_beacon_9123)     */
    { 24, 0xa2220000u, 0x00000000u },   /* nop                                     */
    { 28, 0x0280f809u, 0x0040f809u },   /* jalr  v0                                */
};
static const u8 sig_ft_parse_9123[32] = {
    0x10,0x4f,0xff,0xec, 0x24,0x03,0x00,0x80, 0x10,0x50,0xff,0xea, 0x24,0x03,0x01,0x00,
    0x14,0x51,0xff,0xe7, 0x24,0x03,0x00,0x10, 0x08,0x00,0x00,0x00, 0x25,0x08,0x00,0x01,
};
static const u8 msk_ft_parse_9123[32] = {
    1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 1,1,1,1, 0,0,0,0, 1,1,1,1,
};
static const struct edit edit_ft_parse_9123[] = {
    {  0, 0x104fffecu, 0x3c030000u },   /* lui   v1,%hi(ft_sae_parse_9123)         */
    {  4, 0x24030080u, 0x24630000u },   /* addiu v1,v1,%lo(ft_sae_parse_9123)      */
    {  8, 0x1050ffeau, 0x0060f809u },   /* jalr  v1                                */
    { 12, 0x24030100u, 0x00000000u },   /* nop                                     */
    { 16, 0x1451ffe7u, 0x00000000u },   /* nop                                     */
    { 20, 0x24030010u, 0x00000000u },   /* nop                                     */
};
static const struct ft_place {
    struct rule rule;
    const u8 *code;
} ft_1012[2] = {
    { { "ft-sae-beacon", sig_ft_beacon, msk_ft_beacon, sizeof(sig_ft_beacon), edit_ft_beacon, 2 }, ft_sae_beacon_1012 },
    { { "ft-sae-parse", sig_ft_parse, msk_ft_parse, sizeof(sig_ft_parse), edit_ft_parse, 6 }, ft_sae_parse_1012 },
}, ft_9123[2] = {
    { { "ft-sae-beacon-9123", sig_ft_beacon_9123, msk_ft_beacon_9123, sizeof(sig_ft_beacon_9123), edit_ft_beacon_9123, 4 }, ft_sae_beacon_9123 },
    { { "ft-sae-parse-9123", sig_ft_parse_9123, msk_ft_parse_9123, sizeof(sig_ft_parse_9123), edit_ft_parse_9123, 6 }, ft_sae_parse_9123 },
}, ft_2007[3] = {
    { { "ft-sae-beacon-2007", sig_ft_rodata_2007, msk_ft_rodata_2007, sizeof(sig_ft_rodata_2007), edit_ft_rodata_2007, 1 }, 0 },
    { { "ft-sae-parse-2007",  sig_ft_parse_2007,  msk_ft_parse_2007,  sizeof(sig_ft_parse_2007),  edit_ft_parse_2007,  1 }, 0 },
    { { "ft-sae-idx-2007",    sig_ft_idx_2007,    msk_ft_idx_2007,    sizeof(sig_ft_idx_2007),    edit_ft_idx_2007,    1 }, 0 },
};

/* Distinct receive rules scanned once by sae_apply(). */
static const struct rule *const sae_all_recv[] = {
    &sae_recv[0], &sae_recv[1], &sae_recv_9123,
};
#define N_SAE_RECV (sizeof(sae_all_recv) / sizeof(sae_all_recv[0]))

/* Which receive rules go with which parse rule. */
static const struct sae_build {
    const struct rule *recv;
    u32 n_recv;
    const struct rule *parse;
    const struct ft_place *ft;
    u32 n_ft;
} sae_builds[] = {
    { sae_recv,       2, &sae_parse,      ft_1012, 2 }, /* 10.1.2 */
    { &sae_recv_9123, 1, &sae_parse_9123, ft_9123, 2 }, /* 9.12.3 */
    { &sae_recv[0],   1, &sae_parse_2007, ft_2007, 3 }, /* Unleashed 200.7 */
};
#define N_SAE_BUILDS (sizeof(sae_builds) / sizeof(sae_builds[0]))

/* Expected vendor wlan.ko SHA-256 for each supported build (documentation and
 * the device checklist key off these; the runtime guard is the stock-byte
 * verification below, which is build-specific through these signatures):
 *   4c95ef6aa751.. ZD 10.1.2.0.318 scorpion   (R500 R600 R310 T300)    ni=s2
 *   d8595bbcaec7.. ZD 10.1.2.0.318 wasp 11n    (ZF7372 ZF7352 ZF7055)   ni=s1
 *   f42c30b57683.. ZD 10.1.2.0.318 11ac-wasp   (H500)                   ni=s2
 *   5090cb8b0ab0.. Unleashed 200.7.10.202.145 scorpion (R600)           ni=s2
 *                  (supported for both sae and ft-sae on bit 0x400)
 */

/* Verify one rule without writing: 1 = present and every edit matches stock or
 * is already patched; 0 = absent; -1 = present but a stock word is wrong. */
static int sae_check(const struct rule *r, const u8 *base, u32 size, const u8 **wout)
{
    const u8 *w = mp_find(r, base, size);
    u32 ei;

    *wout = w;
    if (!w)
        return 0;
    for (ei = 0; ei < r->n_edits; ei++) {
        volatile u32 *p = (volatile u32 *)(w + r->edits[ei].off);
        if (*p == r->edits[ei].patched)
            continue;
        if (*p != r->edits[ei].stock)
            return -1;
    }
    return 1;
}

/* Where sae_apply() wrote, for cleanup_module(): the receive words are not in
 * any signature once patched, so the sites are remembered, not searched for. */
static const struct rule *sae_done_rule[3];
static const u8 *sae_done_at[3];
static u32 sae_done;
static const struct sae_build *sae_applied;

static void sae_write(const struct rule *r, const u8 *w, struct mp_tally *t)
{
    u32 ei;

    sae_done_rule[sae_done] = r;
    sae_done_at[sae_done++] = w;
    t->matched++;
    for (ei = 0; ei < r->n_edits; ei++) {
        const struct edit *e = &r->edits[ei];
        volatile u32 *p = (volatile u32 *)(w + e->off);
        if (*p == e->patched) { t->already++; continue; }
        *p = e->patched;
        wlanpatch_flush(p);
        if (*p == e->patched) t->written++; else t->failed++;
    }
}

/* Put the stock words back, last written first.  Only a word that still holds
 * what this module wrote is touched. */
static void sae_revert(void)
{
    while (sae_done) {
        const struct rule *r = sae_done_rule[--sae_done];
        u32 ei = r->n_edits;

        while (ei--) {
            const struct edit *e = &r->edits[ei];
            volatile u32 *p = (volatile u32 *)(sae_done_at[sae_done] + e->off);
            if (*p == e->patched) {
                *p = e->stock;
                wlanpatch_flush(p);
            }
        }
    }
}

/*
 * Apply the sae-passthrough edits all-or-nothing.  Returns:
 *    1  applied (a matching, verifiable build)
 *    0  not a complete target (a site is absent) - leave stock, no error.  A
 *       driver that already holds the edits is one of these: every signature
 *       contains its stock words, so nothing matches and nothing is written
 *       (rmmod puts the stock words back, so only a second load without an
 *       unload in between could meet one, and the module name allows one load).
 *   -1  a site is present but holds an unexpected word - refuse (write nothing)
 *       and surface as a failure.
 */
static int sae_apply(unsigned long base, unsigned long size, struct mp_tally *t)
{
    const u8 *b = (const u8 *)base;
    const u8 *w, *wrecv = 0, *wparse = 0, *wro;
    const struct rule *recv = 0;
    const struct sae_build *parse_of = 0;
    u32 bi, i, n_recv = 0, n_parse = 0;
    int rc, ro, bad, recv_ok;

    t->matched = t->written = t->already = t->failed = 0;

    ro = sae_check(&sae_rodata, b, (u32)size, &wro);
    bad = ro == -1;

    for (i = 0; i < N_SAE_RECV; i++) {
        rc = sae_check(sae_all_recv[i], b, (u32)size, &w);
        if (rc == -1)
            bad = 1;
        if (rc == 1) {
            n_recv++;
            recv = sae_all_recv[i];
            wrecv = w;
        }
    }
    for (bi = 0; bi < N_SAE_BUILDS; bi++) {
        const struct sae_build *sb = &sae_builds[bi];

        rc = sae_check(sb->parse, b, (u32)size, &w);
        if (rc == -1)
            bad = 1;
        if (rc == 1) {
            n_parse++;
            parse_of = sb;
            wparse = w;
        }
    }

    /* Apply only when all three stages are present and verifiable: exactly one
     * receive variant, rodata and exactly one parse rule, of the same build.
     * The RSN selector table (rodata) is the same on every build, so its
     * presence alone means nothing; the receive window and the parse constant
     * site are the build-specific markers and are absent on 10.3.1 (native
     * SAE) and 10.5.1 (recompiled) - those stay inert. */
    recv_ok = (n_recv == 1 && n_parse == 1 &&
               recv >= parse_of->recv && recv < parse_of->recv + parse_of->n_recv);
    if (recv_ok && ro == 1) {
        sae_write(recv, wrecv, t);
        sae_write(&sae_rodata, wro, t);
        sae_write(parse_of->parse, wparse, t);
        sae_applied = parse_of;
        return 1;
    }

    /* Not a complete target: leave stock untouched.  Surface a failure only if
     * a site that IS present holds an unexpected stock word (a corrupted or
     * partially hand-modified driver), never merely because a build is not a
     * target. */
    if (bad) {
        t->failed++;
        return -1;
    }
    return 0;
}

/* The words of both places as they were, in the order of the edits. */
#define FT_WORDS 10
static volatile u32 *ft_at[FT_WORDS];
static u32 ft_was[FT_WORDS];
static u32 ft_words;

/* Put the driver's own words back; the module's code is not called afterwards. */
static void ft_sae_revert(void)
{
    u32 irq;

    if (!ft_words)
        return;
    irq = ft_irq_off();
    while (ft_words) {
        volatile u32 *p = ft_at[--ft_words];

        *p = ft_was[ft_words];
        wlanpatch_flush(p);
    }
    ft_irq_back(irq);
}

/*
 * After sae_apply() has written its words: both places, or neither.  A driver
 * without them, or a word that does not take, leaves WPA3 as it is without
 * 802.11r and does not fail the load.
 */
static void ft_sae_apply(unsigned long base, unsigned long size, struct mp_tally *t)
{
    const struct ft_place *ft = sae_applied->ft;
    u32 n_ft = sae_applied->n_ft;
    const u8 *w[3];
    u32 i, ei, irq;

    t->matched = t->written = t->already = t->failed = 0;
    for (i = 0; i < n_ft; i++) {
        w[i] = mp_find(&ft[i].rule, (const u8 *)base, (u32)size);
        if (w[i])
            t->matched++;
    }
    if (t->matched != n_ft)
        return;

    irq = ft_irq_off();
    for (i = 0; i < n_ft; i++) {
        for (ei = 0; ei < ft[i].rule.n_edits; ei++) {
            const struct edit *e = &ft[i].rule.edits[ei];
            volatile u32 *p = (volatile u32 *)(w[i] + e->off);
            u32 word = e->patched;

            if (ft[i].code && ei < 2) {        /* the low half of a big-endian word */
                u32 code = (u32)(unsigned long)ft[i].code;
                u32 half = ei ? code : (code + 0x8000) >> 16;
                ((u8 *)&word)[2] = (u8)(half >> 8);
                ((u8 *)&word)[3] = (u8)half;
            }
            ft_at[ft_words] = p;
            ft_was[ft_words++] = *p;
            *p = word;
            wlanpatch_flush(p);
            if (*p == word) t->written++; else t->failed++;
        }
    }
    ft_irq_back(irq);
    if (t->failed)
        ft_sae_revert();
}

/* ---- rule table ---------------------------------------------------------- */

static const struct rule rules[] = {
    { "mesh-vlan-rx", sig_mesh,  msk_mesh,  sizeof(sig_mesh),  edit_mesh,  1 },
    { "mesh-vlan-rx-sz", sig_mesh_sz, msk_mesh, sizeof(sig_mesh_sz), edit_mesh, 1 },
    { "mcs-htcap-a",  sig_mcs_a, msk_mcs_a, sizeof(sig_mcs_a), edit_mcs_a, 2 },
    { "mcs-htcap-b",  sig_mcs_b, msk_mcs_b, sizeof(sig_mcs_b), edit_mcs_b, 1 },
};
#define N_RULES (sizeof(rules) / sizeof(rules[0]))

int init_module(void)
{
    struct mp_tally t;
    int sae_rc = 0;

    if (!wlan_base || !wlan_size)
        return -22;                 /* -EINVAL: no wlan base/size supplied */

    mp_apply(rules, N_RULES, wlan_base, wlan_size, &t);
    printk("wlanpatch: matched=%d written=%d already=%d failed=%d\n",
           t.matched, t.written, t.already, t.failed);

    if (t.failed) {
        mp_undo();
        return -5;                  /* -EIO: a write-back did not verify */
    }

    /* WPA3-SAE pass-through is opt-in (sae=1) and all-or-nothing. */
    if (sae) {
        struct mp_tally st;
        sae_rc = sae_apply(wlan_base, wlan_size, &st);
        printk("wlanpatch: sae matched=%d written=%d already=%d failed=%d\n",
               st.matched, st.written, st.already, st.failed);
        if (sae_rc < 0 || st.failed) {
            sae_revert();           /* refused, or a write did not read back: all or nothing, */
            mp_undo();              /* the other rules' words too */
            return -5;              /* -EIO */
        }
        if (sae_rc > 0) {           /* 802.11r for WPA3; a line of its own, the controller reads the one above */
            ft_sae_apply(wlan_base, wlan_size, &st);
            printk("wlanpatch: ft-sae matched=%d written=%d already=%d failed=%d\n",
                   st.matched, st.written, st.already, st.failed);
        }
    }

    if (!(mg_start() | lw_start() | (guest_page ? gp_start() : 0)) && !t.matched && sae_rc <= 0)
        return -19;                 /* -ENODEV: nothing to fix on this firmware */
    return 0;
}

void cleanup_module(void)
{
    gp_stop();
    lw_stop();
    mg_stop();
    ft_sae_revert();
    sae_revert();
    mp_revert(rules, N_RULES, wlan_base, wlan_size);
}
