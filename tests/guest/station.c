// SPDX-License-Identifier: MIT
/*
 * station.c - a stand-in for rmc-station.c on the build host: the station table is the file named by RMC_STATIONS, one
 * "<IPv4 address> <mac> <signed in>" line per station, which signing in or out rewrites. All are on the network 02:00:00:00:00:aa; the IPv6
 * list each one was given goes to "<file>.ipv6", one "<mac> <list>" line per sign-in.
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rmc-guest.h"

/* Finds a station by address or MAC; with set >= 0 it also writes that state. */
static int find(const struct in_addr *address, const uint8_t *mac, int set, struct gp_station *st)
{
    const char *path = getenv("RMC_STATIONS");
    FILE *f = path ? fopen(path, "r") : NULL, *out = NULL;
    char a[32], m[32], tmp[512];
    int in, found = -1;

    if (!f)
        return -1;
    if (set >= 0) {
        snprintf(tmp, sizeof(tmp), "%s.tmp", path);
        out = fopen(tmp, "w");
    }
    while (fscanf(f, "%31s %31s %d", a, m, &in) == 3) {
        struct in_addr one;
        uint8_t bytes[6];

        inet_aton(a, &one);
        gp_parse_mac(m, bytes);
        if (address ? one.s_addr == address->s_addr : !memcmp(bytes, mac, 6)) {
            if (set >= 0)
                in = set;
            memcpy(st->mac, bytes, 6);
            st->ifindex = 1;
            memcpy(st->bssid, "\x02\0\0\0\0\xaa", 6);
            st->signed_in = in;
            found = 0;
        }
        if (out)
            fprintf(out, "%s %s %d\n", a, m, in);
    }
    fclose(f);
    if (out) {
        fclose(out);
        rename(tmp, path);
    }
    return found;
}

int gp_station_by_address(struct in_addr address, struct gp_station *st)
{
    return find(&address, NULL, -1, st);
}

int gp_station_by_mac(const uint8_t mac[6], struct gp_station *st)
{
    return find(NULL, mac, -1, st);
}

int gp_station_sign(struct gp_station *st, int signed_in)
{
    uint8_t mac[6];

    memcpy(mac, st->mac, 6);
    if (signed_in) {
        char path[512], m[18];
        FILE *f;

        snprintf(path, sizeof(path), "%s.ipv6", getenv("RMC_STATIONS"));
        f = fopen(path, "a");
        if (!f)
            return -1;
        gp_format_mac(mac, m);
        fprintf(f, "%s %d\n", m, st->list);
        fclose(f);
    }
    return find(NULL, mac, signed_in != 0, st);
}

/* The web redirects of 9.12.3: the file "<file>.redirect" names the interfaces that have one, one "<name> <address set>"
 * line each. */
int gp_old_driver;

int gp_take_redirect(const char *ifname)
{
    char path[512], tmp[520], name[32];
    int set, found = -1;
    FILE *f, *out;

    snprintf(path, sizeof(path), "%s.redirect", getenv("RMC_STATIONS"));
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    f = fopen(path, "r");
    if (!f)
        return -1;
    out = fopen(tmp, "w");
    while (fscanf(f, "%31s %d", name, &set) == 2) {
        if (!strcmp(name, ifname)) {
            found = set;
            set = 0;
        }
        if (out)
            fprintf(out, "%s %d\n", name, set);
    }
    fclose(f);
    if (out)
        fclose(out);
    if (found == 1)
        rename(tmp, path);
    return found;
}
