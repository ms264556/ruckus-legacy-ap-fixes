// SPDX-License-Identifier: MIT
/*
 * rmc-relay.c - brings the web requests of guests who are not signed in to the portal on ZoneDirector 9.12.3.
 *
 * That firmware's driver sends such a request to the controller. With no address in the network's redirect the patched
 * driver module offers it on this AP instead, as a frame of EtherType 0x88b5 on lo (guest_page.h). From there it goes, with
 * its addresses translated (rmc-nat.c), into the tap device "rmcguest", where the kernel's own TCP serves the portal; the
 * answers come out of it and leave as frames on the guest's network. The device has the portal's address and nothing is
 * routed through it. The portal listens on this device alone.
 *
 * A tap device and not a tun one: this kernel's tun leaves a packet without its device, and the kernel faults on it (seen on a
 * ZF7962, 2026-12-28). It asks for no address (IFF_NOARP), so every frame out of it is an answer.
 *
 * A kernel that has faulted since the start (whatever faulted) gets no device, and the module's part for guests stays off
 * at the next start: deploy/hook.sh reads GR_OFF, and writes it when the AP restarts soon after loading the module. While
 * that file is there, or the kernel has faulted, no guest gets a page, and all stay shut out.
 *
 * The firmware writes the redirect's address again whenever it sets the network up. gr_networks() takes it out within a
 * second; until then the request goes to the controller, which does not answer, so the guest just waits.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "rmc-guest.h"
#include "rmc-nat.h"
#include "rmc-relay.h"

#define MAX_NETWORKS 32
#define MAX_AT_ONCE  64                /* packets each way before the portal has its turn */

static struct gn_table table;
static struct { uint8_t bssid[6]; uint32_t ifindex; } networks[MAX_NETWORKS];
static int nnetworks;
static uint8_t own[6];                 /* the device's MAC */
static int tap = -1, from = -1, to = -1;

static int set_up(void)
{
    struct ifreq r;
    struct sockaddr_in *a = (struct sockaddr_in *)(void *)&r.ifr_addr;
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), bad;

    if (s < 0)
        return -1;
    memset(&r, 0, sizeof(r));
    strcpy(r.ifr_name, GR_DEVICE);
    a->sin_family = AF_INET;
    a->sin_addr.s_addr = htonl(GN_SERVER);
    bad = ioctl(s, SIOCSIFADDR, &r);
    a->sin_family = AF_INET;
    a->sin_addr.s_addr = htonl(0xffffff00u);
    bad = bad || ioctl(s, SIOCSIFNETMASK, &r) || ioctl(s, SIOCGIFFLAGS, &r);
    r.ifr_flags |= IFF_UP | IFF_RUNNING | IFF_NOARP;
    bad = bad || ioctl(s, SIOCSIFFLAGS, &r) || ioctl(s, SIOCGIFHWADDR, &r);
    memcpy(own, r.ifr_hwaddr.sa_data, 6);
    close(s);
    return bad ? -1 : 0;
}

static const char *path_of(const char *variable, const char *path)
{
    const char *env = getenv(variable);     /* tests */

    return env && *env ? env : path;
}

/* 1 after an oops: the kernel's die() sets this bit (add_taint(TAINT_DIE)). */
static int faulted(void)
{
    unsigned long mask = 0;
    FILE *f = fopen(path_of("RMC_TAINTED", GR_TAINTED), "re");

    if (!f)
        return 0;
    if (fscanf(f, "%lu", &mask) != 1)
        mask = 0;
    fclose(f);
    return (mask >> 7) & 1;
}

static void gr_close(void)
{
    if (tap >= 0)
        close(tap);
    if (from >= 0)
        close(from);
    if (to >= 0)
        close(to);
    tap = from = to = -1;
}

static int allowed(void)
{
    static int told;
    const char *mark = path_of("RMC_GUEST_PAGE_OFF", GR_OFF);
    int fault = faulted(), noted = access(mark, F_OK) == 0, off = fault || noted;

    if (fault && !noted) {
        FILE *f = fopen(mark, "we");
        if (f) {
            fputs("fault\n", f);
            fclose(f);
        }
    }
    if (off) {
        if (!told)
            gp_log("the guest page is off: %s", fault ? "the kernel has faulted" : "the AP did not stay up with it");
        gr_close();
    }
    told = off;
    return !off;
}

int gr_open(void)
{
    struct sockaddr_ll lo;
    struct ifreq r;
    int e;

    if (!allowed()) {
        errno = EPERM;
        return -1;
    }
    if (to >= 0)
        return 0;
    memset(&r, 0, sizeof(r));
    strcpy(r.ifr_name, GR_DEVICE);
    r.ifr_flags = IFF_TAP | IFF_NO_PI;
    memset(&lo, 0, sizeof(lo));
    lo.sll_family = AF_PACKET;
    lo.sll_protocol = htons(GN_ETHERTYPE);
    lo.sll_ifindex = (int)if_nametoindex("lo");
    tap = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    /* TUNSETIFF refuses a tun device of this name; asked again all the same, for what a tun does to this kernel. */
    if (tap < 0 || ioctl(tap, TUNSETIFF, &r) || ioctl(tap, TUNGETIFF, &r))
        goto failed;
    if ((r.ifr_flags & 0x000f) != IFF_TAP) {
        errno = EINVAL;
        goto failed;
    }
    if (set_up())
        goto failed;
    /* Bound to no protocol first: until bind() names lo it would take frames from every interface. */
    from = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (from < 0 || bind(from, (struct sockaddr *)&lo, sizeof(lo)))
        goto failed;
    to = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (to >= 0)
        return 0;
failed:
    e = errno;
    gr_close();
    errno = e;
    return -1;
}

void gr_networks(void)
{
    struct if_nameindex *all = if_nameindex(), *i;
    int s = to < 0 ? -1 : socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), n = 0;

    for (i = all; i && i->if_index && s >= 0 && n < MAX_NETWORKS; i++) {
        struct ifreq r;
        int taken;

        if (strncmp(i->if_name, "wlan", 4) || (taken = gp_take_redirect(i->if_name)) < 0)
            continue;
        memset(&r, 0, sizeof(r));
        strncpy(r.ifr_name, i->if_name, sizeof(r.ifr_name) - 1);
        if (ioctl(s, SIOCGIFHWADDR, &r))
            continue;
        if (taken)
            gp_log("%s: its web requests come here", i->if_name);
        memcpy(networks[n].bssid, r.ifr_hwaddr.sa_data, 6);
        networks[n++].ifindex = i->if_index;
    }
    nnetworks = n;
    if (s >= 0)
        close(s);
    if (all)
        if_freenameindex(all);
}

/* The guest network with this BSSID; 0 for none. */
static uint32_t network(const uint8_t bssid[6])
{
    int i;

    for (i = 0; i < nnetworks; i++)
        if (!memcmp(networks[i].bssid, bssid, 6))
            return networks[i].ifindex;
    return 0;
}

void gr_poll(struct pollfd fds[GR_FDS])
{
    fds[0].fd = from;
    fds[1].fd = tap;
    fds[0].events = fds[1].events = POLLIN;
}

void gr_pump(void)
{
    static uint8_t in[2048], out[GN_FRAME_MAX], packet[GN_FRAME_MAX];
    int64_t now = gp_mono_ms();
    ssize_t n;
    size_t len;
    int i;

    /* A longer frame is cut to the buffer, and dropped for its length. A full queue loses the packet, as any network may. */
    for (i = 0; i < MAX_AT_ONCE && (n = recv(from, in, sizeof(in), 0)) >= 0; i++)
        if (n >= 14 && network(in) && (len = gn_from_guest(&table, now, in, (size_t)n, packet + 14))) {
            memcpy(packet, own, 6);
            memcpy(packet + 6, in + 6, 6);
            packet[12] = ETH_P_IP >> 8;
            packet[13] = ETH_P_IP & 0xff;
            if (write(tap, packet, 14 + len) < 0 && errno != EAGAIN && errno != ENOBUFS)
                gp_log("cannot write to " GR_DEVICE ": %s", strerror(errno));
        }
    for (i = 0; i < MAX_AT_ONCE && (n = read(tap, in, sizeof(in))) >= 0; i++) {
        struct sockaddr_ll a;

        if (n < 14 || in[12] != ETH_P_IP >> 8 || in[13] != (ETH_P_IP & 0xff)
            || !(len = gn_to_guest(&table, now, in + 14, (size_t)n - 14, out)))
            continue;
        memset(&a, 0, sizeof(a));
        a.sll_family = AF_PACKET;
        a.sll_protocol = htons(ETH_P_IP);
        a.sll_ifindex = (int)network(out + 6);
        if (a.sll_ifindex)
            sendto(to, out, len, 0, (struct sockaddr *)&a, sizeof(a));
    }
}

int gr_guest(struct in_addr address, uint8_t mac[6])
{
    const struct gn_guest *g = gn_by_address(&table, ntohl(address.s_addr));

    if (!g)
        return -1;
    memcpy(mac, g->mac, 6);
    return 0;
}
