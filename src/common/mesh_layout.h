/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * mesh_layout.h - the sk_buff offsets mesh_gari.h needs, as each kernel has them.
 *
 * Each offset comes with the instruction that reads it in a function of the
 * kernel's own: the layout is used only when every one of them is there.
 */
#ifndef MESH_LAYOUT_H
#define MESH_LAYOUT_H

typedef unsigned short u16;

#define MG_PROOFS 7

struct mg_layout {
    u16 len, data_len, protocol, data;
    u16 mac_header;
    u16 head;           /* 0: mac_header is a pointer; else a u16 offset from head */
    u16 dev;            /* only read with MG_BRIDGE_HOOKS */
    /* in: 0 skb_make_writable(), 1 br_handle_frame(), 2 br_dev_queue_push_xmit() */
    struct { u32 word; u32 in; } proof[MG_PROOFS];
};

#endif /* MESH_LAYOUT_H */
