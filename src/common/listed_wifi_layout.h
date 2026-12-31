/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * listed_wifi_layout.h - the kernel offsets listed_wifi.h needs, as each kernel has
 * them. Each comes with the instruction that reads it in a function of the kernel's
 * own: a layout is used only when every one of them is there.
 */
#ifndef LISTED_WIFI_LAYOUT_H
#define LISTED_WIFI_LAYOUT_H

#define LW_PROOFS 16

struct lw_layout {
    u16 len, data_len, data;            /* sk_buff */
    u16 mac_header, head;               /* head 0: mac_header is a pointer */
    u16 dev, vlan, vlan_shift;
    u16 dev_port;                       /* net_device: its bridge port */
    u16 mode, mode_word;                /* bridge port: 2 client, 3 isolated client */
    u16 fdb_mac, fdb_local, fdb_vlan, fdb_vlan_word;
    u16 hash;                           /* bridge: its forwarding table */
    u16 addr_first;                     /* __br_fdb_get(bridge, address, vlan) */
    const char *lookup;                 /* the function that searches the table */
    struct { u32 word; u32 in; } proof[LW_PROOFS];
};

/* in: */
#define LW_COPY    0    /* skb_copy() */
#define LW_FINISH  1    /* br_handle_frame_finish() */
#define LW_DELIVER 2    /* should_deliver(), br_forward() where that is inlined */
#define LW_LOOKUP  3    /* .lookup */

#endif /* LISTED_WIFI_LAYOUT_H */
