/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * mesh_yield.h - keeps a mesh AP's working uplink when an AP cabled to it only
 * could have a better one.
 *
 * Every mesh beacon (EtherType 0x88bc) also carries the sender's best wireless
 * candidate and its score.  meshd in 3.6 drops its own uplink when a wired
 * neighbour's candidate is clearly better (event 18, FOUND_MAP_MAP_ON_ETH), even
 * if that neighbour has no uplink, or only the one through this AP.  Both APs are
 * then without one until an attempt of either succeeds, and it starts again.
 *
 * So while this AP has a wireless uplink, the score is cleared in the beacons of
 * a wired neighbour that has no other way to the network.  meshd reads 0 as the
 * lowest score.  A neighbour that is a root, has a wireless uplink, is about to
 * take one, or hangs on another AP is left alone: dropping the uplink then is what
 * prevents a loop.  Only this AP gets the changed beacon: one that goes on to
 * another wired port keeps its score.  See docs/mesh-yield.md.
 *
 * Included by mesh_gari.h, whose hooks see the beacons.
 */
#ifndef MESH_YIELD_H
#define MESH_YIELD_H

/* Offsets from the MAC header; the same in 3.6.2 and 5.2.2. */
#define MY_FLAGS       0x21     /* low byte of the flags */
#define MY_STATE       0x22
#define MY_IE          0x2b6    /* the sender's own element, 0xdd */
#define MY_PATH        0x2de    /* in it: 2, length, the APs from the root to the sender */
#define MY_CAND_IE     0x3b8    /* the candidate's element, 0xdd */
#define MY_SCORE       0x3ce
#define MY_NEED        0x3d0

#define MY_ASSOCIATED  0x02     /* has a wireless uplink, or is connecting */
#define MY_ROOT        0x04
#define MY_UPLINK      0x08
#define MY_PRIORITY    0x10

#define MY_FRESH       5000ul   /* jiffies: 5 s at HZ 1000, 20 s at 250; one beacon a second */

static u8 my_air, my_said;
static unsigned long my_air_at;

/* Notes from an own beacon whether this AP has a wireless uplink. */
static void my_own_beacon(const u8 *m)
{
    my_air = m[MY_STATE] == 'M' && (m[MY_FLAGS] & MY_ASSOCIATED);
    my_air_at = jiffies;
}

/* Whether `own` is on the sender's path, other than as the sender. */
static int my_on_path(const u8 *m, const u8 *own)
{
    u32 n = m[MY_PATH + 1], i;

    if (m[MY_PATH] != 2 || n % 6 || n > 60)
        return 0;
    for (i = 0; i + 6 < n; i += 6)
        if (mg_same(m + MY_PATH + 2 + i, own))
            return 1;
    return 0;
}

/* Whether the score of this wired neighbour's beacon, MY_NEED bytes, does not count. */
static int my_keeps(const u8 *m, const u8 *own)
{
    u8 flags = m[MY_FLAGS];

    if (!my_air || jiffies - my_air_at > MY_FRESH)
        return 0;
    if (m[MY_IE] != 0xdd || m[MY_CAND_IE] != 0xdd || !(m[MY_SCORE] | m[MY_SCORE + 1]))
        return 0;
    if (flags & (MY_ASSOCIATED | MY_ROOT | MY_PRIORITY))
        return 0;
    if (m[MY_STATE] == 'I')
        return !(flags & MY_UPLINK);
    return m[MY_STATE] == 'K' && my_on_path(m, own);
}

static void my_clear(u8 *m)
{
    m[MY_SCORE] = m[MY_SCORE + 1] = 0;
    if (!my_said) {
        my_said = 1;
        printk("mesh-yield: kept the uplink from a wired neighbour without its own\n");
    }
}

#endif /* MESH_YIELD_H */
