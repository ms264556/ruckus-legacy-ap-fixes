/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * wlan_fils.c (ARM, 4.4.60) - minimal module stub.
 *
 * struct module, .modinfo and vermagic in the vendor layout: state/list at
 * 0x00, name at 0x0c, init at 0xdc, exit at 0x1bc, total 0x200 bytes.  Only
 * name/init/exit are set; the loader fills the rest at load time.
 */
typedef unsigned int u32;

struct module_stub {
    u32 state;
    u32 list_next;
    u32 list_prev;
    char name[64];
    unsigned char pad0[0xdc - 0x0c - 64];
    int (*init)(void);
    unsigned char pad1[0x1bc - 0xdc - 4];
    void (*exit)(void);
    unsigned char pad2[0x200 - 0x1bc - 4];
} __attribute__((packed));

extern int wlanpatch_init(void);
extern void wlanpatch_cleanup(void);

struct module_stub __this_module
    __attribute__((section(".gnu.linkonce.this_module"), used)) = {
    .name = "wlanpatch",
    .init = wlanpatch_init,
    .exit = wlanpatch_cleanup,
};

static const char mod_license[] __attribute__((section(".modinfo"), used)) =
    "license=GPL";
static const char mod_depends[] __attribute__((section(".modinfo"), used)) =
    "depends=";
static const char mod_vermagic[] __attribute__((section(".modinfo"), used)) =
    "vermagic=4.4.60 SMP mod_unload ARMv7 p2v8 ";
