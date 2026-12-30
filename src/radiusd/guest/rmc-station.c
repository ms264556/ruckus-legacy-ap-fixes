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
 *   13   { 0, lists*, ifindex, count, 0 IPv4 / 1 IPv6, ..., MAC } the access lists that apply to the client
 *
 * "Signed in" only stops the redirect to the portal. What a client may reach is decided by its own access lists, or by
 * the network's when it has none, and a guest network's end with "deny all". So signing in also gives the client the
 * lists the firmware's controller daemon gives a guest whom its controller signs in, and signing out takes them away,
 * which leaves the client with the network's.
 *
 * Command 5 is what that daemon uses for the controller's own "signed in", with the same two lifetimes. Both exist in
 * 10.1.2, 10.3.1, 10.5.1 and Unleashed 200.15 (not in 9.8.3 and 9.12.3). The record's layout differs between them; it is
 * recognised by the interface's name, which the record holds beside its index.
 *
 * 9.12.3 has no such table (gp_old_driver). There the wireless driver itself holds a guest back: a client has the flags
 * 0x04 (authorised) and 0x08 (restricted), and a restricted one gets ARP, DHCP and DNS through and its web requests to the
 * network's redirect. They are read and written with ioctl 0x89f8 on the network's interface, the calls its configuration
 * daemon uses, and the redirect with ioctl 0x898f as { 4, 0 set / 1 get, the length, { interface name, settings* } }.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "rmc-guest.h"

#define RKS_IOCTL          0x898f
#define GET_BY_MAC         1
#define SET_SIGNED_IN      5
#define GET_BY_IPV4        12
#define SET_LISTS          13
#define SIGNED_IN_SECONDS  864000
#define SIGNED_OUT_SECONDS 300
#define RECORD_MAX         4096    /* more than any release writes (1216) */

/* The guest's access lists, by the firmware's fixed numbers and in its order: ARP, DNS and DHCP; for IPv6 neighbour
 * discovery, DHCPv6, router solicitations, no router advertisements and no DHCPv6 answers. The network's own list and
 * "allow all" follow. What stands here wins over the network's own list, so three of the firmware's are left out: PPPoE
 * (0xca), and TCP 80 and 443 of its controller (0xcd, for IPv6 0xd1), which has no page for guests here. */
static const uint32_t guest_lists[2][5] = {
    { 0xc0, 0xc1, 0xc2 },
    { 0xc5, 0xc7, 0xc6, 0xc9, 0xc8 },
};
static const uint32_t guest_list_count[2] = { 3, 5 };
#define ALLOW_ALL          0xbe
#define DENY_ALL           0xbf

/* Offsets in the record, then the length of command 13's argument and the MAC's offset in it. */
static const struct { int mac, ifindex, signed_in, ifname, lists_len, lists_mac; } layouts[] = {
    { 0x00, 0x0c, 0x315, 0x31a, 36, 24 },  /* 10.5.1 */
    { 0x18, 0x24, 0x315, 0x31a, 36, 24 },  /* Unleashed 200.15 */
    { 0x00, 0x0c, 0x2d2, 0x2d6, 36, 24 },  /* 10.3.1 */
    { 0x00, 0x0c, 0x0bc, 0x0c0, 32, 20 },  /* 10.1.2 */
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

/* The BSSID: the address of the network's interface. */
static int bssid_of(const char *ifname, uint8_t bssid[6])
{
    struct ifreq r;
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), ret;

    if (s < 0)
        return -1;
    memset(&r, 0, sizeof(r));
    strncpy(r.ifr_name, ifname, sizeof(r.ifr_name) - 1);
    ret = ioctl(s, SIOCGIFHWADDR, &r);
    close(s);
    memcpy(bssid, r.ifr_hwaddr.sa_data, 6);
    return ret == -1 ? -1 : 0;
}

/* ---- 9.12.3 -------------------------------------------------------------------------------------------------------- */

int gp_old_driver;

#define TAC_IOCTL        0x89f8
#define TAC_SET_CLIENT   0x1000
#define TAC_GET_CLIENT   0x4000
#define CLIENT_SETTINGS  0x13e
#define CLIENT_RECORD    0x70
#define CLIENT_AUTHORISED 0x04
#define CLIENT_RESTRICTED 0x08
#define CLIENT_KEPT      0x41      /* the others a set would clear */
#define REDIRECT_LEN     0x1f0
#define REDIRECT_ON      0x12e

static int driver_call(const char *ifname, uint16_t op, void *arg, uint16_t len)
{
    struct { char name[IFNAMSIZ]; void *arg; uint16_t len, op; } r;
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), ret;

    if (s < 0)
        return -1;
    memset(&r, 0, sizeof(r));
    strncpy(r.name, ifname, sizeof(r.name) - 1);
    r.arg = arg;
    r.len = len;
    r.op = op;
    ret = ioctl(s, TAC_IOCTL, &r);
    close(s);
    return ret == -1 ? -1 : 0;
}

/* A client of the interface's radio, on whichever of its networks. mac may be st's own. */
static int driver_client(const char *ifname, const uint8_t mac[6], struct gp_station *st, uint16_t *flags)
{
    static uint8_t record[CLIENT_RECORD];
    struct { uint16_t count; uint8_t mac[6], bssid[6]; char ifname[16]; uint8_t pad[2], address[4]; void *record; } a;

    memset(&a, 0, sizeof(a));
    memset(record, 0, sizeof(record));
    a.count = 1;
    memcpy(a.mac, mac, 6);
    a.record = record;
    if (driver_call(ifname, TAC_GET_CLIENT, &a, sizeof(a)) || memcmp(record, mac, 6))
        return -1;
    a.ifname[sizeof(a.ifname) - 1] = 0;
    memcpy(flags, record + 6, sizeof(*flags));
    memset(st, 0, sizeof(*st));
    memcpy(st->mac, record, 6);
    memcpy(st->bssid, a.bssid, 6);
    st->ifindex = if_nametoindex(a.ifname);
    st->signed_in = (*flags & (CLIENT_AUTHORISED | CLIENT_RESTRICTED)) == CLIENT_AUTHORISED;
    return st->ifindex ? 0 : -1;
}

static int driver_sign(struct gp_station *st, int signed_in)
{
    uint8_t settings[CLIENT_SETTINGS];
    struct { uint32_t zero[2], len; void *settings; uint32_t rest[2]; } a = { { 0, 0 }, sizeof(settings), settings, { 0, 0 } };
    char name[IF_NAMESIZE];
    uint16_t flags;

    if (!if_indextoname(st->ifindex, name) || driver_client(name, st->mac, st, &flags) || !if_indextoname(st->ifindex, name))
        return -1;
    if (st->signed_in == (signed_in != 0))
        return 0;
    flags = (uint16_t)((flags & CLIENT_KEPT) | CLIENT_AUTHORISED | (signed_in ? 0 : CLIENT_RESTRICTED));
    memset(settings, 0, sizeof(settings));     /* 0 leaves its VLAN, key and idle time alone */
    memcpy(settings + 3, st->mac, 6);
    memcpy(settings + 9, &flags, sizeof(flags));
    if (driver_call(name, TAC_SET_CLIENT, &a, sizeof(a)) || driver_client(name, st->mac, st, &flags))
        return -1;
    return st->signed_in == (signed_in != 0) ? 0 : -1;
}

int gp_take_redirect(const char *ifname)
{
    static uint8_t settings[REDIRECT_LEN];
    struct { char name[IFNAMSIZ]; void *settings; } c;
    struct { uint32_t module, command, len; void *arg; } a = { 4, 1, sizeof(c), &c };
    uint32_t address;
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), ret;

    if (s < 0)
        return -1;
    memset(&c, 0, sizeof(c));
    memset(settings, 0, sizeof(settings));
    strncpy(c.name, ifname, sizeof(c.name) - 1);
    c.settings = settings;
    ret = ioctl(s, RKS_IOCTL, &a) == -1 || !settings[REDIRECT_ON] ? -1 : 0;
    memcpy(&address, settings, sizeof(address));
    if (!ret && address) {
        memset(settings, 0, sizeof(address));
        a.command = 0;
        ret = ioctl(s, RKS_IOCTL, &a) == -1 ? -1 : 1;
    }
    close(s);
    return ret;
}

/* ---- the station table --------------------------------------------------------------------------------------------- */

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
        st->layout = (int)i;
        st->list = 0;
        if (bssid_of(name, st->bssid))
            memset(st->bssid, 0, 6);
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
        if (!strncmp(i->if_name, "wlan", 4)) {
            uint16_t flags;

            found = gp_old_driver ? driver_client(i->if_name, mac, st, &flags) : by_mac_on(i->if_index, mac, st);
        }
    if (all)
        if_freenameindex(all);
    return found;
}

/* The lists of a signed-in guest, IPv4 (family 0) or IPv6 (1), with the network's own; returns how many. */
uint32_t gp_station_lists(uint32_t family, int own, uint32_t lists[GP_STATION_LISTS])
{
    uint32_t count = guest_list_count[family];

    /* None would leave its IPv6 to the network's lists, or on 200.15 to its IPv4 ones. */
    if (family && !own) {
        lists[0] = DENY_ALL;
        return 1;
    }
    memcpy(lists, guest_lists[family], count * sizeof(lists[0]));
    if (own && own != ALLOW_ALL)
        lists[count++] = (uint32_t)own;
    lists[count++] = ALLOW_ALL;
    return count;
}

/* Gives a station the guest's access lists, or takes its own away. */
static int set_lists(const struct gp_station *st, int give)
{
    uint32_t family;
    int ret = 0;

    for (family = 0; family < 2; family++) {
        uint32_t lists[GP_STATION_LISTS] = { 0 }, count = 0;
        union {
            struct { uint32_t zero; void *lists; uint32_t ifindex, count, family; } head;
            uint8_t bytes[36];
        } a;

        memset(&a, 0, sizeof(a));
        if (give)
            count = gp_station_lists(family, st->list, lists);
        a.head.lists = lists;
        a.head.ifindex = st->ifindex;
        a.head.count = count;
        a.head.family = family;
        memcpy(a.bytes + layouts[st->layout].lists_mac, st->mac, 6);
        if (call(SET_LISTS, &a, (uint32_t)layouts[st->layout].lists_len))
            ret = -1;
    }
    return ret;
}

static int set_signed_in(struct gp_station *st, int signed_in)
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

int gp_station_sign(struct gp_station *st, int signed_in)
{
    int lists;

    if (gp_old_driver)
        return driver_sign(st, signed_in);
    lists = set_lists(st, signed_in);
    if (signed_in && (lists || set_signed_in(st, 1))) {
        set_lists(st, 0);
        set_signed_in(st, 0);
        return -1;
    }
    if (!signed_in && (set_signed_in(st, 0) || lists))
        return -1;
    return 0;
}
