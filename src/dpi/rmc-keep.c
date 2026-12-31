// SPDX-License-Identifier: MIT
/* rmc-keep - see rmc-keep.h and docs/dpi.md, "After a restart". */
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <mtd/mtd-abi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>
#include <utime.h>

#include "rmc-keep.h"

#define HEADER    64
#define CATS      5
#define MIN_BITS  20                /* 5 of them are the categories: one name in 2^15 that is on no list is taken for one that is */
#define MAX_PARTS 12
#define NEWER_S   86400
#define FLASH     0x1000000u        /* tried on 16 MB (ZF7962) and on twice that (ZF7372) alone */
#define PROGRAM   0x80000u          /* rmc-radiusd's at most (scripts/build-radiusd.sh) */

#ifndef KEEP_FLASH
#define KEEP_FLASH   "/dev/mtd0"
#define KEEP_MTD     "/proc/mtd"
#define KEEP_RUNNING "/proc/v54bsp/running_img"
#define KEEP_WRITER  "/dev/mtd"     /* what the paths of the flash begin with */
#endif

struct room { uint32_t at, size; };
struct kept {
    uint64_t seed, sum, lists;      /* sum: of the packed entries; lists: of the filter's sources */
    int64_t built_at;
    uint32_t seg_len, seg_count_len, length, bits, web_id[CATS];
    int nroom;
    struct room room[MAX_PARTS];
};

static struct kept have;
static unsigned char *packed;

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint64_t rd64(const unsigned char *p) { return (uint64_t)rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static uint64_t fnv(uint64_t h, const unsigned char *p, size_t n) { while (n--) { h ^= *p++; h *= 0x100000001b3ULL; } return h; }
#define FNV_START 0xcbf29ce484222325ULL

/* ---- where there is room ------------------------------------------------------------------------------------------ */

static int blank(int fd, uint32_t from, uint32_t to)
{
    unsigned char b[4096];
    while (from < to) {
        size_t n = to - from < sizeof b ? to - from : sizeof b;
        if (pread(fd, b, n, from) != (ssize_t)n) return 0;
        for (size_t i = 0; i < n; i++) if (b[i] != 0xff) return 0;
        from += (uint32_t)n;
    }
    return 1;
}

static int lies_in(uint32_t at, const struct kept *k)
{
    for (int i = 0; i < k->nroom; i++) if (at >= k->room[i].at && at - k->room[i].at < k->room[i].size) return 1;
    return 0;
}

/* The erase blocks behind the image of a slot; least: where its root file system starts, which the image has to reach. mine: the start of
 * rmc-radiusd, old: the list before. The controller's FlashTail finds the running slot's by the same rules. */
static void behind_image(int fd, uint32_t at, uint32_t least, uint32_t end, uint32_t erase, uint32_t mine, const struct kept *old, struct room *r)
{
    unsigned char h[160];
    r->size = 0;
    if (pread(fd, h, sizeof h, at) != sizeof h || memcmp(h, "RCKS", 4)) return;
    int signs = (h[0x28] << 8 | h[0x29]) >= 4;                              /* earlier formats have no signature */
    if (signs && be32(h + 0x84)) return;                                   /* it is behind the image */
    uint32_t image = be32(h + 0x10);
    if (image > end - at) return;
    image += at + h[9];
    if (image <= least) return;
    r->at = (image + erase - 1) / erase * erase;
    if (r->at >= end || !blank(fd, image, r->at)) return;
    /* An image that ends with its block leaves no gap that shows whether something follows it. Without signatures it is what a longer image
     * before it left: 9.12.3 on the ZF7372 ends so. */
    if (signs && image == r->at && r->at != mine && !lies_in(r->at, old) && !blank(fd, r->at, r->at + erase)) return;
    r->size = (end - r->at) / erase * erase;
}

static uint32_t conf_number(const char *path, const char *name)
{
    char line[160];
    uint32_t v = 0;
    FILE *f = path ? fopen(path, "r") : NULL;
    if (!f) return 0;
    while (fgets(line, sizeof line, f)) if (!strncmp(line, name, strlen(name))) v = (uint32_t)strtoul(line + strlen(name), NULL, 10);
    fclose(f);
    return v;
}

/* The slots are "rcks_wlan.*", the running one with its root file system in a partition of its own behind it. */
static int find_room(int fd, const char *radius_conf, const struct kept *old, struct room *room, uint32_t *erase)
{
    struct { uint32_t size; char name[40]; } p[16];
    char line[160], root[40];
    int n = 0, count = 0, running = -1;
    uint32_t at = 0, whole = 0;
    FILE *f = fopen(KEEP_RUNNING, "r");
    if (f) { if (fscanf(f, "%d", &running) != 1) running = -1; fclose(f); }
    snprintf(root, sizeof root, "v54_$rootfs$_%d", running);
    f = fopen(KEEP_MTD, "r");
    if (!f) return 0;
    while (n < 16 && fgets(line, sizeof line, f)) {
        unsigned number, size, block;
        if (sscanf(line, "mtd%u: %x %x \"%39[^\"]\"", &number, &size, &block, p[n].name) != 4) continue;
        if ((int)number != n) break;
        if (!n) { whole = size; *erase = block; }
        p[n++].size = size;
    }
    fclose(f);
    for (int i = 1; i < n; i++) at += p[i].size;
    if (n < 3 || !*erase || at != whole || (whole != FLASH && whole != 2 * FLASH)) return 0;       /* at: the partitions lie end to end */
    uint32_t mine = conf_number(radius_conf, "TAIL_OFFSET="), length = conf_number(radius_conf, "TAIL_LENGTH=");
    at = 0;
    for (int i = 1; i < n; at += p[i++].size) {
        if (strncmp(p[i].name, "rcks_wlan.", 10)) continue;
        int runs = i + 1 < n && !strcmp(p[i + 1].name, root);
        struct room *r = &room[count];
        behind_image(fd, at, runs ? at + p[i].size : at, at + p[i].size + (runs ? p[i + 1].size : 0), *erase, mine, old, r);
        /* rmc-radiusd goes to the front of the running slot's. Its blocks are left out also while it is not there: flash.conf comes after it. */
        if (r->size && runs) {
            uint32_t behind = r->at + PROGRAM, end = r->at + r->size;
            if (mine >= r->at && mine < end && mine + length > behind) behind = mine + length;
            behind = (behind + *erase - 1) / *erase * *erase;
            *r = (struct room){ behind, behind < end ? end - behind : 0 };
        }
        if (r->size) count++;
        if (count == 2) break;
    }
    return count;
}

/* ---- writing ------------------------------------------------------------------------------------------------------- */

/* Whether an upgrade runs: one of the firmware's or the controller's tools, or any other process with the flash open for writing. */
static int upgrading(void)
{
    static const char *const tools[] = { "fw", "flashcp", "flash_erase" };
    char path[300], text[256];
    int found = 0;
    DIR *proc = opendir("/proc"), *fds;
    struct dirent *p, *d;
    if (!proc) return 1;
    while (!found && (p = readdir(proc))) {
        if (!isdigit((unsigned char)p->d_name[0]) || atoi(p->d_name) == (int)getpid()) continue;
        snprintf(path, sizeof path, "/proc/%.20s/cmdline", p->d_name);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        ssize_t n = fd < 0 ? -1 : read(fd, text, sizeof text - 1);
        if (fd >= 0) close(fd);
        if (n > 0) {
            text[n] = 0;
            const char *name = strrchr(text, '/') ? strrchr(text, '/') + 1 : text;
            for (size_t i = 0; i < sizeof tools / sizeof *tools; i++) found |= !strcmp(name, tools[i]);
        }
        snprintf(path, sizeof path, "/proc/%.20s/fd", p->d_name);
        if (!(fds = opendir(path))) continue;
        while (!found && (d = readdir(fds))) {
            unsigned flags = 0;
            snprintf(path, sizeof path, "/proc/%.20s/fd/%.20s", p->d_name, d->d_name);
            n = readlink(path, text, sizeof text - 1);
            if (n <= 0) continue;
            text[n] = 0;
            if (strncmp(text, KEEP_WRITER, strlen(KEEP_WRITER))) continue;
            snprintf(path, sizeof path, "/proc/%.20s/fdinfo/%.20s", p->d_name, d->d_name);
            FILE *f = fopen(path, "r");
            if (f) { while (fgets(path, sizeof path, f)) if (sscanf(path, "flags: %o", &flags) == 1) break; fclose(f); }
            found = (flags & O_ACCMODE) != O_RDONLY;
        }
        closedir(fds);
    }
    closedir(proc);
    return found;
}

static int same(int fd, uint32_t at, const unsigned char *b, uint32_t n)
{
    unsigned char t[4096];
    for (uint32_t i = 0; i < n; i += sizeof t) {
        size_t m = n - i < sizeof t ? n - i : sizeof t;
        if (pread(fd, t, m, at + i) != (ssize_t)m || memcmp(t, b + i, m)) return 0;
    }
    return 1;
}

/* 1 without a change when the block is not the list's any more: an upgrade takes seconds too, and may have begun or ended since the last one. */
static int write_block(int fd, uint32_t at, const unsigned char *b, uint32_t erase, const char *radius_conf, const struct kept *k)
{
    struct room now[MAX_PARTS];
    uint32_t size = 0;
    if (same(fd, at, b, erase)) return 0;
#ifdef KEEP_TEST
    if (between) between();                                                /* the test's upgrade */
#endif
    if (upgrading() || find_room(fd, radius_conf, k, now, &size) != k->nroom || size != erase || memcmp(now, k->room, sizeof *now * (size_t)k->nroom)) return 1;
#ifndef KEEP_TEST
    struct erase_info_user e = { at, erase };
    if (ioctl(fd, MEMERASE, &e)) return -1;
#endif
    for (uint32_t i = 0; i < erase; ) {
        ssize_t n = pwrite(fd, b + i, erase - i < 4096 ? erase - i : 4096, at + i);
        if (n <= 0) return -1;
        i += (uint32_t)n;
    }
    return same(fd, at, b, erase) ? 0 : -1;
}

static int read_conf(const char *path, struct kept *k)
{
    unsigned long long seed, sum, lists;
    long long built;
    int ok;
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    memset(k, 0, sizeof *k);
    ok = fscanf(f, "%llx %llx %llx %lld %u %u %u %u %u %u %u %u %u %d", &seed, &sum, &lists, &built, &k->seg_len, &k->seg_count_len, &k->length, &k->bits,
                &k->web_id[0], &k->web_id[1], &k->web_id[2], &k->web_id[3], &k->web_id[4], &k->nroom) == 14 && k->nroom > 0 && k->nroom <= MAX_PARTS;
    for (int i = 0; ok && i < k->nroom; i++) ok = fscanf(f, "%u %u", &k->room[i].at, &k->room[i].size) == 2;
    fclose(f);
    k->seed = seed; k->sum = sum; k->lists = lists; k->built_at = built;
    uint64_t room = 0;
    for (int i = 0; ok && i < k->nroom; i++) room += k->room[i].size;
    /* What it says is used to read the flash and to find entries. */
    return ok && k->seg_len && !(k->seg_len & (k->seg_len - 1)) && k->bits >= MIN_BITS && k->bits <= 32 && k->length <= 1u << 24
        && (uint64_t)k->seg_count_len + 2ULL * k->seg_len <= k->length && room < 1u << 24 && room * 8 >= (uint64_t)k->length * k->bits ? 0 : -1;
}

static int write_conf(const char *path, const struct kept *k)
{
    char tmp[256];
    snprintf(tmp, sizeof tmp, "%s.new", path);
    FILE *f = fopen(tmp, "w");
    if (!f) return -1;
    fprintf(f, "%llx %llx %llx %lld %u %u %u %u %u %u %u %u %u %d", (unsigned long long)k->seed, (unsigned long long)k->sum, (unsigned long long)k->lists,
            (long long)k->built_at, k->seg_len, k->seg_count_len, k->length, k->bits, k->web_id[0], k->web_id[1], k->web_id[2], k->web_id[3], k->web_id[4], k->nroom);
    for (int i = 0; i < k->nroom; i++) fprintf(f, " %u %u", k->room[i].at, k->room[i].size);
    fputc('\n', f);
    if (fflush(f) || fsync(fileno(f))) { fclose(f); unlink(tmp); return -1; }
    fclose(f);
    return rename(tmp, path);
}

/* Maps a filter file and reads its header; its size, 0 when it is none. */
static size_t open_filter(const char *path, const unsigned char **map, struct kept *k)
{
    struct stat st;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    if (fstat(fd, &st) || st.st_size < HEADER) { close(fd); return 0; }
    const unsigned char *b = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (b == MAP_FAILED) return 0;
    memset(k, 0, sizeof *k);
    k->seed = rd64(b + 8);
    k->seg_len = rd32(b + 16);
    k->seg_count_len = rd32(b + 20);
    k->length = rd32(b + 24);
    k->built_at = (int64_t)rd64(b + 32);
    for (int i = 0; i < CATS; i++) k->web_id[i] = b[40 + i];
    uint64_t sources = rd32(b + 56), all = HEADER + 4ULL * k->length + sources + rd32(b + 60);
    if (memcmp(b, "RMCF", 4) || rd32(b + 4) != 1 || !k->length || k->length > 1u << 24 || all != (uint64_t)st.st_size) { munmap((void *)b, (size_t)st.st_size); return 0; }
    k->lists = fnv(FNV_START, b + HEADER + 4 * (size_t)k->length, (size_t)sources);
    *map = b;
    return (size_t)st.st_size;
}

int keep_store(const char *path, const char *conf, const char *radius_conf)
{
    struct kept k;
    const unsigned char *map;
    const char *why = NULL;
    unsigned char *block = NULL;
    uint32_t erase = 0, fill = 0;
    uint64_t room = 0, held = 0;
    int part = 0, nheld = 0, wrote = 0, r = 0;
    struct kept old;
    size_t size = open_filter(path, &map, &k);
    if (!size) return 1;
    int fd = open(KEEP_FLASH, O_RDWR | O_CLOEXEC);
    if (fd < 0) { why = "the flash does not open"; goto out; }
    if (read_conf(conf, &old)) old.nroom = 0;
    if (upgrading()) { why = "an upgrade runs"; goto out; }
    k.nroom = find_room(fd, radius_conf, &old, k.room, &erase);
    for (int i = 0; i < k.nroom; i++) room += k.room[i].size;
    k.bits = room * 8 / k.length > 32 ? 32 : (uint32_t)(room * 8 / k.length);
    if (k.bits < MIN_BITS) { why = "the flash has no room for a list this long"; goto out; }
    block = malloc(erase);
    if (!block) { why = "no memory"; goto out; }
    /* What it describes goes now. Without a sum it is no list, but still says which blocks are the list's. */
    uint64_t lists = k.lists;
    k.lists = 0;
    if (write_conf(conf, &k)) { why = "/writable did not take its description"; goto out; }
    wrote = 1;
    k.lists = lists;
    memset(block, 0xff, erase);
    k.sum = FNV_START;
    uint32_t at = 0;
    for (uint32_t i = 0; i <= k.length; i++) {
        if (i < k.length) { held = held << k.bits | (rd32(map + HEADER + 4 * (size_t)i) & (uint32_t)((1ULL << k.bits) - 1)); nheld += (int)k.bits; }
        else if (nheld) { held <<= 8 - nheld; nheld = 8; }                 /* fewer than 8 are left */
        while (nheld >= 8) {
            nheld -= 8;
            block[fill++] = (unsigned char)(held >> nheld);
            if (fill < erase) continue;
            k.sum = fnv(k.sum, block, fill);
            if ((r = write_block(fd, k.room[part].at + at, block, erase, radius_conf, &k))) { why = r > 0 ? "an upgrade began" : "the flash did not take it"; goto out; }
            memset(block, 0xff, erase);
            fill = 0;
            at += erase;
            if (at == k.room[part].size) { part++; at = 0; }
        }
    }
    if (fill) {
        k.sum = fnv(k.sum, block, fill);
        if ((r = write_block(fd, k.room[part].at + at, block, erase, radius_conf, &k))) { why = r > 0 ? "an upgrade began" : "the flash did not take it"; goto out; }
    }
    if (write_conf(conf, &k)) why = "/writable did not take its description";
    else syslog(LOG_INFO, "list kept in flash: %u entries of %u bits", k.length, k.bits);
out:
    if (why) syslog(LOG_WARNING, "list not kept in flash: %s", why);
    free(block);
    if (fd >= 0) close(fd);
    munmap((void *)map, size);
    return !why ? 0 : wrote && r <= 0 ? -1 : 1;
}

/* ---- looking up ---------------------------------------------------------------------------------------------------- */

void keep_unload(void) { free(packed); packed = NULL; }
int keep_loaded(void) { return packed != NULL; }

int keep_load(const char *conf)
{
    static int told;
    keep_unload();
    if (read_conf(conf, &have)) return -1;
    size_t n = (size_t)(((uint64_t)have.length * have.bits + 7) / 8), at = 0;
    int fd = open(KEEP_FLASH, O_RDONLY | O_CLOEXEC);
    unsigned char *b = fd < 0 ? NULL : malloc(n + 8);
    for (int i = 0; b && i < have.nroom && at < n; i++) {
        size_t m = n - at < have.room[i].size ? n - at : have.room[i].size;
        if (pread(fd, b + at, m, have.room[i].at) != (ssize_t)m) break;
        at += m;
    }
    if (fd >= 0) close(fd);
    if (!b || at != n || fnv(FNV_START, b, n) != have.sum) {
        if (!told++) syslog(LOG_WARNING, "the kept list is not in the flash any more");
        free(b);
        return -1;
    }
    memset(b + n, 0, 8);
    packed = b;
    told = 0;
    return 0;
}

int keep_due(const char *path, const char *conf, const char *radius_conf)
{
    struct kept k, old;
    struct stat list, program;
    const unsigned char *b;
    size_t size = open_filter(path, &b, &k);
    if (!size) return 0;
    munmap((void *)b, size);
    /* The first one an AP gets may lack a list the controller has not loaded yet. */
    if (read_conf(conf, &old) || old.lists != k.lists || k.length > old.length + old.length / 8 || old.built_at > k.built_at || k.built_at - old.built_at >= NEWER_S) return 1;
    /* A sign-in program written since may lie over it. Looked at once for each. */
    if (stat(conf, &list) || stat(radius_conf, &program) || program.st_mtime < list.st_mtime) return 0;
    int gone = keep_load(conf);
    keep_unload();
    if (!gone) utime(conf, NULL);
    return gone != 0;
}

static uint32_t entry(uint32_t i)
{
    uint64_t bit = (uint64_t)i * have.bits, v = 0;
    const unsigned char *p = packed + bit / 8;
    for (int j = 0; j < 5; j++) v = v << 8 | p[j];
    return (uint32_t)(v >> (40 - have.bits - bit % 8) & ((1ULL << have.bits) - 1));
}

/* As probe() in rmc-filter.c, with the bits that are there. */
static unsigned probe(const char *name, size_t len)
{
    uint64_t k = fnv(FNV_START, (const unsigned char *)name, len) + have.seed;
    k ^= k >> 33; k *= 0xff51afd7ed558ccdULL;
    k ^= k >> 33; k *= 0xc4ceb9fe1a85ec53ULL;
    k ^= k >> 33;
    uint32_t mask = have.seg_len - 1, a = (uint32_t)((k >> 32) * have.seg_count_len >> 32);
    uint32_t b = (a + have.seg_len) ^ ((uint32_t)(k >> 18) & mask), c = (a + 2 * have.seg_len) ^ ((uint32_t)k & mask);
    uint32_t v = entry(a) ^ entry(b) ^ entry(c), print = (uint32_t)(k ^ (k >> 32)) & 0x7ffffff;
    return v >> 5 == (print & (uint32_t)((1ULL << (have.bits - 5)) - 1)) ? v & 31 : 0;
}

int keep_categories(const char *host, uint32_t *cats)
{
    size_t len = strlen(host);
    char www[260];
    int n = 0;
    if (!packed || !len || len > 253) return 0;
    unsigned m = probe(host, len);
    if (!m && strncmp(host, "www.", 4)) { memcpy(www, "www.", 4); memcpy(www + 4, host, len); m = probe(www, len + 4); }
    for (const char *rest = host; !m; ) {
        const char *dot = strchr(rest, '.');
        if (!dot || !strchr(dot + 1, '.')) break;
        rest = dot + 1;
        m = probe(rest, strlen(rest));
    }
    for (int i = 0; i < CATS; i++) if (m >> i & 1) cats[n++] = have.web_id[i];
    return n;
}
