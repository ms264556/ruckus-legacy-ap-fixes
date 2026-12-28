/* SPDX-License-Identifier: MIT */
/* lists.c - the access lists rmc-station.c gives a signed-in guest: the network's own just before "allow all". */
#include <stdio.h>
#include <string.h>

#include "rmc-guest.h"

static int failed;

static void expect(const char *what, uint32_t family, int own, const uint32_t *want, uint32_t n)
{
    uint32_t got[GP_STATION_LISTS] = { 0 }, count = gp_station_lists(family, own, got), i;

    if (count == n && !memcmp(got, want, n * sizeof(got[0])))
        return;
    failed = 1;
    printf("FAIL %s:", what);
    for (i = 0; i < count; i++)
        printf(" %u", got[i]);
    printf("\n");
}

#define EXPECT(what, family, own, ...) do { \
    static const uint32_t want[] = { __VA_ARGS__ }; \
    expect(what, family, own, want, sizeof(want) / sizeof(want[0])); \
} while (0)

int main(void)
{
    EXPECT("IPv4, a network with a list", 0, 57, 192, 202, 193, 194, 205, 57, 190);
    EXPECT("IPv4, an open network", 0, 190, 192, 202, 193, 194, 205, 190);
    EXPECT("IPv4, no line for the network", 0, 0, 192, 202, 193, 194, 205, 190);
    EXPECT("IPv4, a network that is closed", 0, 191, 192, 202, 193, 194, 205, 191, 190);
    EXPECT("IPv6, a network with a list", 1, 57, 197, 199, 198, 201, 200, 209, 57, 190);
    EXPECT("IPv6, an open network", 1, 190, 197, 199, 198, 201, 200, 209, 190);
    EXPECT("IPv6, no line for the network", 1, 0, 191);
    return failed;
}
