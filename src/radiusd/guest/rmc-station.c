// SPDX-License-Identifier: MIT
/*
 * rmc-station.c - the station table (rudb) of an AP that runs ZoneDirector or Unleashed firmware, for "rmc-radiusd
 * portal --stations".
 *
 * The firmware keeps one record per wireless client: its MAC, interface, IPv4 address and whether it is signed in. On a
 * guest network a client that is not signed in reaches only what the AP's guest access list allows. The table is
 * reached with ioctl 0x898f on any socket and an argument of four words: 0, a command, the length and the address of
 * the command's own argument:
 *
 *    1   { ifindex, MAC, record* }            the client's record by MAC, on one interface
 *    5   { ifindex, MAC, signed in, seconds } set "signed in" (a byte behind the MAC) and the record's lifetime
 *   12   { IPv4 address, record* }            the client's record by address
 *
 * Command 5 is what the firmware's controller daemon uses for the controller's own "signed in", with the same two
 * lifetimes. It exists in 10.1.2, 10.3.1, 10.5.1 and Unleashed 200.15 (not in 9.8.3 and 9.12.3). The record's layout
 * differs between them; it is recognised by the interface's name, which the record holds beside its index.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <net/if.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "rmc-guest.h"

#define RKS_IOCTL          0x898f
#define GET_BY_MAC         1
#define SET_SIGNED_IN      5
#define GET_BY_IPV4        12
#define SIGNED_IN_SECONDS  864000
#define SIGNED_OUT_SECONDS 300
#define RECORD_MAX         4096    /* more than any release writes (1216) */

static const struct { int mac, ifindex, signed_in, ifname; } layouts[] = {
    { 0x00, 0x0c, 0x315, 0x31a },  /* 10.5.1 */
    { 0x18, 0x24, 0x315, 0x31a },  /* Unleashed 200.15 */
    { 0x00, 0x0c, 0x2d2, 0x2d6 },  /* 10.3.1 */
    { 0x00, 0x0c, 0x0bc, 0x0c0 },  /* 10.1.2 */
};

static int call(uint32_t command, void *arg, uint32_t len)
{
    struct { uint32_t zero, command, len; void *arg; } a = { 0, command, len, arg };
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), ret;

    if (s < 0)
        return -1;
    ret = ioctl(s, RKS_IOCTL, &a);
    close(s);
    return ret == -1 ? -1 : 0;
}

static int parse(const uint8_t *record, struct gp_station *st)
{
    size_t i;

    for (i = 0; i < sizeof(layouts) / sizeof(layouts[0]); i++) {
        char name[IF_NAMESIZE];
        uint32_t ifindex;

        memcpy(&ifindex, record + layouts[i].ifindex, sizeof(ifindex));
        if (!ifindex || !if_indextoname(ifindex, name)
            || strncmp(name, (const char *)record + layouts[i].ifname, sizeof(name)))
            continue;
        memcpy(st->mac, record + layouts[i].mac, 6);
        st->ifindex = ifindex;
        st->signed_in = record[layouts[i].signed_in] != 0;
        return 0;
    }
    return -1;
}

int gp_station_by_address(struct in_addr address, struct gp_station *st)
{
    static uint8_t record[RECORD_MAX];
    struct { uint32_t address; void *record; } a = { address.s_addr, record };

    memset(record, 0, sizeof(record));
    return call(GET_BY_IPV4, &a, sizeof(a)) ? -1 : parse(record, st);
}

static int by_mac_on(uint32_t ifindex, const uint8_t mac[6], struct gp_station *st)
{
    static uint8_t record[RECORD_MAX];
    struct { uint32_t ifindex; uint8_t mac[6], pad[2]; void *record; } a = { ifindex, { 0 }, { 0 }, record };

    memcpy(a.mac, mac, 6);
    memset(record, 0, sizeof(record));
    return call(GET_BY_MAC, &a, sizeof(a)) || parse(record, st) || memcmp(st->mac, mac, 6) ? -1 : 0;
}

int gp_station_by_mac(const uint8_t mac[6], struct gp_station *st)
{
    struct if_nameindex *all = if_nameindex(), *i;
    int found = -1;

    for (i = all; i && i->if_index && found; i++)
        if (!strncmp(i->if_name, "wlan", 4))
            found = by_mac_on(i->if_index, mac, st);
    if (all)
        if_freenameindex(all);
    return found;
}

int gp_station_sign(struct gp_station *st, int signed_in)
{
    struct { uint32_t ifindex; uint8_t mac[6], signed_in, pad; uint32_t seconds; } a = {
        st->ifindex, { 0 }, signed_in != 0, 0, signed_in ? SIGNED_IN_SECONDS : SIGNED_OUT_SECONDS };
    struct gp_station now;

    memcpy(a.mac, st->mac, 6);
    if (call(SET_SIGNED_IN, &a, sizeof(a)) || by_mac_on(st->ifindex, st->mac, &now) || now.signed_in != (signed_in != 0))
        return -1;
    *st = now;
    return 0;
}
