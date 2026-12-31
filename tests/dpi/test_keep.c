// SPDX-License-Identifier: MIT
/* The kept list against the whole one: a flash as the ZF7962's, 16 MB with two slots, in a file, and at the end one as the ZF7372's. Its image ends and the sign-in program's blocks must stay as they are. */
#define KEEP_TEST
#define KEEP_FLASH   "flash"
#define KEEP_MTD     "mtd"
#define KEEP_RUNNING "running"
#define KEEP_WRITER  flash_path
static char flash_path[4096];
static void (*between)(void);
#include "../../src/dpi/rmc-keep.c"
#include "../../src/urlfilter/rmc-filter.h"
#include <assert.h>
#include <signal.h>
#include <sys/wait.h>
#include <time.h>

#define ERASE 0x40000u
static unsigned char *flash;
static size_t whole = 1 << 24;

static void put(const char *path, const char *text) { FILE *f = fopen(path, "w"); assert(f && fputs(text, f) >= 0); fclose(f); }
static void image(uint32_t at, uint32_t size, int version, int sign)
{
    unsigned char *h = flash + at;
    for (uint32_t i = 0; i < size + 160; i++) h[i] = (unsigned char)(i * 7 + 1);
    memcpy(h, "RCKS", 4);
    h[9] = 160;
    h[0x10] = (unsigned char)(size >> 24); h[0x11] = (unsigned char)(size >> 16); h[0x12] = (unsigned char)(size >> 8); h[0x13] = (unsigned char)size;
    h[0x28] = 0; h[0x29] = (unsigned char)version;
    h[0x84] = h[0x85] = h[0x86] = 0; h[0x87] = (unsigned char)sign;
}
static void save(void) { FILE *f = fopen("flash", "wb"); assert(f && fwrite(flash, 1, whole, f) == whole); fclose(f); }
static void check_untouched(uint32_t from, uint32_t to)
{
    unsigned char *b = malloc(to - from);
    int fd = open("flash", O_RDONLY);
    assert(pread(fd, b, to - from, from) == (ssize_t)(to - from) && !memcmp(b, flash + from, to - from));
    close(fd);
    free(b);
}

static void build(const char *out, int names, int64_t when)
{
    char err[200], line[120];
    unsigned char ids[5] = { 56, 27, 11, 14, 44 };
    FILE *a = fopen("list-a", "w"), *b = fopen("list-b", "w");
    for (int i = 0; i < names; i++) fprintf(i % 3 ? a : b, "name%d.listed%d.example\n", i, i % 977);
    fputs("both.example\n", a); fputs("both.example\n", b);
    fclose(a); fclose(b);
    int n = snprintf(line, sizeof line, "2 %s/list-a\n3 %s/list-b\n", getenv("PWD"), getenv("PWD"));
    if (rmc_filter_build(line, (size_t)n, "", 0, ids, ".", out, when, 0, err, sizeof err)) { fprintf(stderr, "%s\n", err); abort(); }
}

static void compare(const char *path, int names, uint32_t bits)
{
    struct rmc_filter f;
    char host[80];
    uint32_t cats[5];
    int wrong = 0;
    assert(!rmc_filter_open(&f, path) && have.bits == bits);
    for (int i = 0; i < names; i++) {
        snprintf(host, sizeof host, "%sname%d.listed%d.example", i % 5 ? "" : "cdn.", i, i % 977);
        assert(rmc_filter_lookup(&f, host) == (i % 3 ? 4u : 8u));
        assert(keep_categories(host, cats) == 1 && cats[0] == (i % 3 ? 11u : 14u));
        snprintf(host, sizeof host, "other%d.example", i);
        assert(!rmc_filter_lookup(&f, host));
        wrong += keep_categories(host, cats) != 0;
    }
    assert(keep_categories("both.example", cats) == 2 && cats[0] == 11 && cats[1] == 14);
    printf("%d names, %u bits: %d of %d others taken for listed\n", names, have.bits, wrong, names);
    assert(wrong <= names / 4000 + 1);
    rmc_filter_close(&f);
}

/* An upgrade while the list is written: a longer image comes into the spare slot. */
static int blocks;
static void longer_image(void)
{
    if (++blocks != 2) return;
    image(0x740000, 0x700000 - 160, 3, 0);
    int fd = open("flash", O_WRONLY);
    assert(pwrite(fd, flash + 0x740000, 0x700000, 0x740000) == 0x700000);
    close(fd);
}
static pid_t writer;
static void open_writer(void)
{
    int p[2];
    if (++blocks != 2 || pipe(p)) return;
    if (!(writer = fork())) { int fd = open("flash", O_WRONLY); assert(fd >= 0 && write(p[1], "x", 1) == 1); pause(); _exit(0); }
    char c;
    assert(read(p[0], &c, 1) == 1);
}
static void usual(void)
{
    memset(flash, 0xff, 1 << 24);
    image(0x40000, 6475616, 3, 0); image(0x740000, 6811488, 3, 0);
    memset(flash + 0x680000, 0x55, 520906);
    save(); unlink("conf");
    between = NULL; blocks = 0;
}

int main(void)
{
    flash = malloc(1 << 24);
    snprintf(flash_path, sizeof flash_path, "%s/flash", getenv("PWD"));
    memset(flash, 0xff, 1 << 24);
    image(0x40000, 6475616, 3, 0);                                         /* 9.12.3.0.166 */
    image(0x740000, 6811488, 3, 0);                                        /* 2.6.0.0.388 */
    memset(flash + 0x680000, 0x55, 520906);                                /* rmc-radiusd.gz */
    memset(flash + 0xe00000, 0x33, 1000);                                  /* the rest of a longer image */
    memset(flash + 0xe40000, 0x44, 0x1c0000);
    save();
    put("mtd", "dev:    size   erasesize  name\nmtd0: 01000000 00040000 \"ar7100-nor0\"\nmtd1: 00040000 00040000 \"RedBoot\"\nmtd2: 00120000 00040000 \"rcks_wlan.main\"\n"
        "mtd3: 005e0000 00040000 \"v54_$rootfs$_1\"\nmtd4: 00700000 00040000 \"rcks_wlan.bkup\"\nmtd5: 00140000 00040000 \"datafs\"\nmtd6: 0003f000 00040000 \"FIS directory\"\n"
        "mtd7: 00001000 00040000 \"RedBoot config\"\nmtd8: 00040000 00040000 \"Board Data\"\n");
    put("running", "1\n");
    put("radius", "TAIL_OFFSET=6815744\nTAIL_LENGTH=520906\n");

    build("filter", 220000, 1000000);
    assert(keep_due("filter", "conf", "radius") && !keep_store("filter", "conf", "radius"));
    assert(!keep_load("conf") && have.nroom == 2 && have.room[0].at == 0x700000 && have.room[0].size == ERASE && have.room[1].at == 0xdc0000 && have.room[1].size == 2 * ERASE);
    compare("filter", 220000, 786432u * 8 / have.length);
    check_untouched(0, 0x700000); check_untouched(0x740000, 0xdc0000); check_untouched(0xe40000, 1 << 24);

    build("newer", 3000, 1000000 + 3600);
    assert(!keep_due("newer", "conf", "radius"));
    build("newer", 3000, 1000000 + 86400);
    assert(keep_due("newer", "conf", "radius") && !keep_store("newer", "conf", "radius") && !keep_load("conf"));
    compare("newer", 3000, 32);

    build("longer", 30000, 1000000 + 86400 + 60);
    assert(keep_due("longer", "conf", "radius"));

    /* The sign-in program or an upgrade came over it. */
    int fd = open("flash", O_WRONLY);
    assert(pwrite(fd, "x", 1, 0x700010) == 1);
    close(fd);
    assert(keep_load("conf") && !keep_loaded());

    /* The sign-in program written again: due when it lies over the list, not when the list is whole. */
    build("filter", 220000, 1000000);
    assert(!keep_store("filter", "conf", "radius"));
    struct utimbuf later = { time(NULL) + 5, time(NULL) + 5 };
    assert(!utime("radius", &later) && !keep_due("filter", "conf", "radius"));
    fd = open("flash", O_WRONLY);
    assert(pwrite(fd, "x", 1, 0x700010) == 1);
    close(fd);
    assert(keep_due("filter", "conf", "radius") && !keep_store("filter", "conf", "radius") && !keep_load("conf"));
    keep_unload();

    /* A signed image is followed by its signature; bytes behind an image may be one too. */
    image(0x740000, 6811488, 4, 1); save(); unlink("conf");
    assert(keep_store("filter", "conf", "radius") && access("conf", F_OK));
    check_untouched(0, 1 << 24);
    image(0x740000, 6811488, 3, 0); flash[0x740000 + 160 + 6811488 + 9] = 1; save();
    assert(keep_store("filter", "conf", "radius"));
    check_untouched(0, 1 << 24);

    /* 1: an upgrade that ends or begins between two blocks */
    usual(); between = longer_image;
    assert(keep_store("filter", "conf", "radius") == 1 && blocks == 2 && keep_load("conf"));
    check_untouched(0x740000, 0xe40000); check_untouched(0, 0x700000);
    usual(); between = open_writer;
    assert(keep_store("filter", "conf", "radius") == 1 && blocks == 2 && writer > 0);
    check_untouched(0x740000, 1 << 24);
    between = NULL; blocks = 0;
    assert(keep_store("filter", "conf", "radius") == 1 && !blocks);        /* and none is begun while it runs */
    assert(!kill(writer, SIGKILL) && waitpid(writer, NULL, 0) == writer);
    assert(!keep_store("filter", "conf", "radius") && !keep_load("conf"));

    /* 2: a header that covers the kernel alone */
    usual(); image(0x40000, 0x120000 - 160, 3, 0); save();
    assert(!keep_store("newer", "conf", "radius") && !keep_load("conf") && have.nroom == 1 && have.room[0].at == 0xdc0000);
    check_untouched(0, 0xdc0000);

    /* 3: an image that ends with its block, of a format with signatures, and something behind it; not when that is the list itself */
    usual(); image(0x740000, 0x680000 - 160, 4, 0); flash[0xdc0000 + 5] = 1; save();
    assert(!keep_store("newer", "conf", "radius") && !keep_load("conf") && have.nroom == 1 && have.room[0].at == 0x700000);
    check_untouched(0x740000, 1 << 24);
    flash[0xdc0000 + 5] = 0xff; save(); unlink("conf");
    assert(!keep_store("filter", "conf", "radius") && !keep_load("conf") && have.nroom == 2);
    build("filter", 210000, 1000000 + 90000);
    assert(!keep_store("filter", "conf", "radius") && !keep_load("conf") && have.nroom == 2);

    /* 6: the sign-in program's blocks before flash.conf is there */
    usual(); unlink("radius");
    assert(!keep_store("filter", "conf", "radius") && !keep_load("conf") && have.room[0].at == 0x700000);
    check_untouched(0, 0x700000);
    keep_unload();

    /* 11: a flash of another size */
    usual();
    put("mtd", "dev:    size   erasesize  name\nmtd0: 04000000 00040000 \"nor0\"\nmtd1: 00040000 00040000 \"RedBoot\"\nmtd2: 03fc0000 00040000 \"rcks_wlan.main\"\n");
    assert(keep_store("filter", "conf", "radius") == 1);
    check_untouched(0, 1 << 24);

    /* The ZF7372: 9.12.3.0.166 runs, ends with its block and has the rest of a longer image behind it; the other slot's image is signed. */
    free(flash);
    whole = 2 << 24;
    assert((flash = malloc(whole)));
    memset(flash, 0xff, whole);
    image(0x40000, 0x820000 - 160, 3, 0);
    memset(flash + 0x860000, 0x55, 0x250000);
    memset(flash + 0xd40000, 0x44, 0x2c0000);
    image(0x1000000, 8748896, 4, 2);
    memset(flash + 0x1d00000, 0x33, 0x300000);
    save(); unlink("conf");
    put("mtd", "dev:    size   erasesize  name\nmtd0: 02000000 00010000 \"ar7100-nor0\"\nmtd1: 00040000 00010000 \"u-boot\"\nmtd2: 00120000 00010000 \"rcks_wlan.main\"\n"
        "mtd3: 00be0000 00010000 \"v54_$rootfs$_1\"\nmtd4: 00200000 00010000 \"datafs\"\nmtd5: 00040000 00010000 \"u-boot-env\"\nmtd6: 00080000 00010000 \"Board Data\"\n"
        "mtd7: 00d00000 00010000 \"rcks_wlan.bkup\"\nmtd8: 00300000 00010000 \"datafs2\"\n");
    build("filter", 220000, 1000000);
    assert(!keep_store("filter", "conf", "radius") && !keep_load("conf") && have.nroom == 1 && have.room[0].at == 0x8e0000 && have.room[0].size == 0x460000);
    compare("filter", 220000, 32);
    check_untouched(0, 0x8e0000); check_untouched(0x8e0000 + (4 * have.length + 0xffff) / 0x10000 * 0x10000, (uint32_t)whole);
    keep_unload();
    puts("kept list: ok");
    return 0;
}
