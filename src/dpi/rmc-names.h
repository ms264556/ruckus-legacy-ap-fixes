/* SPDX-License-Identifier: MIT */
/* rmc-names.h - which application a host name, port or address belongs to. */
#ifndef RMC_NAMES_H
#define RMC_NAMES_H

enum { NO_CLASS, CALL, GAME };

struct app {
    const char *suffix;          /* of the host name, on whole labels */
    const char *name, *category; /* as SmartZone APs report them (docs/firmware/application-qos.md of the controller) */
    int class;
};

/* The application of a lower-case host name, NULL when it is none of the table's. */
const struct app *app_of_host(const char *host);
/* The application of traffic to an address (IPv4 as ::ffff:a.b.c.d) and port nobody asked a name for, or NULL. */
const struct app *app_of_server(const unsigned char ip[16], int udp, int port);
/* The part of a host name that names its owner: "a.b.example.co.nz" gives "example.co.nz". */
const char *site_of_host(const char *host);

#endif
