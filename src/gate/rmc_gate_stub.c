/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * rmc_gate_stub.c - struct module, .modinfo and the vermagic for the 2.6.32.24 MIPS kernels, as src/mips/wlan_fils.c.
 */
typedef unsigned int u32;

extern int init_module(void);
extern void cleanup_module(void);

struct module_stub {
    u32 state, list_next, list_prev;
    char name[64];
    unsigned char pad0[0xbc - 0x0c - 64];
    int (*init)(void);
    unsigned char pad1[0x120 - 0xbc - 4];
    void (*exit)(void);
    unsigned char pad2[0x130 - 0x120 - 4];
} __attribute__((packed));

struct module_stub __this_module __attribute__((section(".gnu.linkonce.this_module"), used)) = {
    .name = "rmc_gate",
    .init = init_module,
    .exit = cleanup_module,
};

static const char mod_license[] __attribute__((section(".modinfo"), used)) = "license=GPL";
static const char mod_depends[] __attribute__((section(".modinfo"), used)) = "depends=";
static const char mod_vermagic[] __attribute__((section(".modinfo"), used)) = "vermagic=2.6.32.24 mod_unload MIPS32_R2 32BIT ";
