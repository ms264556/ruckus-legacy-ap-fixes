/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
/*
 * rmc-dpi.h - what rmc_dpi.ko and the program rmc-dpi say to each other (docs/dpi.md).
 *
 * To the program: frames of EtherType DPI_ETHERTYPE on lo, an Ethernet header, struct dpi_msg, then the client's frame from
 * its Ethernet header on. From the program: struct dpi_cmd written to /proc/rmc_dpi, any number at once. The flows are read
 * from the same file, struct dpi_flow each, those with traffic since the last read; a read of 0 bytes ends a round.
 * Native byte order, but for what is copied from a packet.
 */
#ifndef RMC_DPI_H
#define RMC_DPI_H

#define DPI_PROC      "rmc_dpi"
#define DPI_ETHERTYPE 0x88b6      /* IEEE 802: for local experiments, the second */
#define DPI_WLANS     128

/* What a network does, by the number of its interface (wlan32: 32). */
#define DPI_BLOCK     1           /* names are asked for before the frame goes on, and HTTP/3 is dropped */
#define DPI_COUNT     2           /* traffic is counted, names are told */
#define DPI_PRIO      4           /* flows of a class are marked, names are told */
#define DPI_GUARD     8           /* a client's router advertisements and DHCP answers are dropped */

#define DPI_ASK       1           /* the frame is held until DPI_VERDICT or DPI_HOLD_MS */
#define DPI_TELL      2

#define DPI_UP        1           /* from a client: DNS question, TLS ClientHello or HTTP request */
#define DPI_DOWN      2           /* to a client: DNS answer */

#define DPI_HOLD_MS   200

struct dpi_msg {
    unsigned char kind, dir, wlan, l2;   /* l2: bytes before the IP header, 14 or 18 */
    unsigned int id;
};

struct dpi_key {
    unsigned char mac[6];                /* the client */
    unsigned char proto, wlan;           /* wlan: the client's interface, not part of the key */
    unsigned char ip[16];                /* the other side, IPv4 as ::ffff:a.b.c.d */
    unsigned char port[2];               /* its port */
    unsigned char tos, pad;              /* the class, 0 for none */
};

struct dpi_flow {
    struct dpi_key key;
    unsigned int up, down;               /* bytes of IP since the last read */
};

#define DPI_VERDICT   1                  /* id; arg 1 lets the frame go on, 0 drops it */
#define DPI_NET       2                  /* id: interface number, arg: DPI_BLOCK | ... */
#define DPI_CLASS     3                  /* key: mark this flow's packets with key.tos */

struct dpi_cmd {
    unsigned int op, id, arg;
    struct dpi_key key;
};

#endif
