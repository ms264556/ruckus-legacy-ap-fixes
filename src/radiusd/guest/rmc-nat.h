// SPDX-License-Identifier: MIT
/*
 * rmc-nat.h - the address translation between guests who are not signed in and the portal on this AP, for ZoneDirector
 * 9.12.3. See rmc-nat.c.
 */
#ifndef RMC_NAT_H
#define RMC_NAT_H

#include <stddef.h>
#include <stdint.h>

#define GN_ETHERTYPE  0x88b5           /* guest_page.h's */
#define GN_SERVER     0xa9fe110bu      /* 169.254.17.11, the portal's address */
#define GN_PORT       9999             /* and its port */
#define GN_FIRST      0xa9fe1180u      /* 169.254.17.128, the first guest's stand-in address */
#define GN_GUESTS     120
#define GN_CONNS      16               /* of one guest */
#define GN_PACKET_MAX 1500
#define GN_FRAME_MAX  (14 + GN_PACKET_MAX)
#define GN_IDLE_MS    60000            /* a guest quiet for that long gives its place to a new one */

struct gn_conn {
    uint32_t guest, asked;             /* the guest's own address, and the one it asked for; guest 0: free */
    uint16_t port;                     /* the guest's */
    int64_t at_ms;
};

struct gn_guest {
    uint8_t mac[6], bssid[6];
    int used;
    int64_t at_ms;
    struct gn_conn conns[GN_CONNS];
};

struct gn_table {
    struct gn_guest guests[GN_GUESTS];
};

/* A guest's frame as the module hands it over, to the packet for the portal in out. Returns its length, 0 to drop it. */
size_t gn_from_guest(struct gn_table *t, int64_t now_ms, const uint8_t *frame, size_t len, uint8_t out[GN_PACKET_MAX]);
/* The portal's packet, to the frame for the guest in out. Returns its length, 0 to drop it. */
size_t gn_to_guest(struct gn_table *t, int64_t now_ms, const uint8_t *packet, size_t len, uint8_t out[GN_FRAME_MAX]);
/* Who has a stand-in address (host order); NULL for nobody. */
const struct gn_guest *gn_by_address(const struct gn_table *t, uint32_t address);

#endif
