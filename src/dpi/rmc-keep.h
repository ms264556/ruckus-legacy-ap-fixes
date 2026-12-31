/* SPDX-License-Identifier: MIT */
#ifndef RMC_KEEP_H
#define RMC_KEEP_H
/*
 * The last list of rmc-urlfilter (src/urlfilter/rmc-filter.h) in the flash of an AP whose /writable has no room for it: in
 * the ends of the two firmware slots that no image uses, with entries as wide as that room allows. For the time after a
 * restart in which the controller does not answer.
 */
#include <stdint.h>

/* Writes the filter at path into the flash and what is needed to find it again to conf, a file on /writable. radius_conf is
 * rmc-radiusd's flash.conf; its blocks are left alone, also before it is there. Returns 0 also when the flash has it already. With a line to
 * syslog: 1 when there was no room or an upgrade ran or began, -1 when the flash or /writable did not take it. */
int keep_store(const char *path, const char *conf, const char *radius_conf);
/* Whether the filter at path is another than the kept one and due to be written: a day newer, of other lists, a good deal longer, or the kept one is
 * damaged since rmc-radiusd was written to the flash again. */
int keep_due(const char *path, const char *conf, const char *radius_conf);
/* Reads the kept list into memory; -1 when there is none, or the flash holds something else by now. */
int keep_load(const char *conf);
void keep_unload(void);
int keep_loaded(void);
/* The web categories of a host, at most 5 (rmc_filter_lookup). */
int keep_categories(const char *host, uint32_t *cats);
#endif
