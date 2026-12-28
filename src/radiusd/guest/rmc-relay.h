// SPDX-License-Identifier: MIT
/*
 * rmc-relay.h - brings the web requests of guests who are not signed in to the portal on ZoneDirector 9.12.3. See rmc-relay.c.
 */
#ifndef RMC_RELAY_H
#define RMC_RELAY_H

#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>

#define GR_DEVICE "rmcguest"
#define GR_FDS    2
#define GR_TAINTED "/proc/sys/kernel/tainted"
#define GR_OFF    "/writable/ruckus-ap-fixes/guest-page.off"

/* Sets the device up, unless it is already; 0 or -1 (errno), to be tried again. Takes it down when it may no longer be used. */
int gr_open(void);
/* Finds the guest networks and takes the address out of their redirects; to be called every second. */
void gr_networks(void);
/* What to poll for, and what to call afterwards. */
void gr_poll(struct pollfd fds[GR_FDS]);
void gr_pump(void);
/* The guest behind an address the portal sees; -1 for nobody. */
int gr_guest(struct in_addr address, uint8_t mac[6]);

#endif
