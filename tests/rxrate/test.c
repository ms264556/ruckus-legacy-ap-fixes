/* The reader of src/common/rxrate.c against receive statuses as a driver hands them over, on the build host. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RXRATE_HOST_TEST
#define printk kernel_printk
volatile unsigned long jiffies = 1000;
#include "../../src/common/rxrate.c"

void msleep(unsigned int ms) {}
static struct pktlog_funcs *packet_log;
void *__symbol_get(const char *name) { return &packet_log; }
void __symbol_put(const char *name) {}

static int failed;
#define CHECK(what) do { if (!(what)) { printf("FAIL line %d: %s\n", __LINE__, #what); failed = 1; } } while (0)

/* One data frame from the station whose address ends in <who>: the rate byte, the flags, more of an aggregate to come. */
static void frame(u8 who, u8 rate, u32 flags, u8 more, u8 control)
{
    static _Alignas(8) u8 data[96], rs[48];
    void *what[2] = { data, rs };
    u16 length = 100;
    memset(data, 0, sizeof data);
    memset(rs, 0, sizeof rs);
    data[48] = control;
    data[49] = 1;                                 /* to the AP */
    data[48 + 10 + 5] = who;
    memcpy(rs + 4, &length, 2);
    rs[10] = rate;
    rs[25] = more;
    memcpy(rs + 28, &flags, 4);
    listener.call[4] == ath_heard ? ath_heard(0, what, 0) : 0;
}

static unsigned rate_of(u8 who)
{
    static char said[4096], want[16];
    char *at;
    unsigned kbps = 0;
    said[get_rates(said, 0)] = 0;
    sprintf(want, "0000000000%02x ", who);
    if ((at = strstr(said, want))) sscanf(at + 13, "%u", &kbps);
    return kbps;
}

int main(void)
{
    int i;
    CHECK(rxrate_init() == 0 && packet_log == &listener);
    CHECK(rxrate_init() == -16);                  /* a log that is at work is left alone */

    for (i = 0; i < 20; i++) frame(1, 0x87, 0xc, 0, 0x88);          /* MCS 7, 40 MHz, short guard interval */
    for (i = 0; i < 40; i++) frame(1, 0x87, 0, 1, 0x88);            /* inside an aggregate: not counted */
    CHECK(rate_of(1) == 150000);
    for (i = 0; i < 15; i++) frame(2, 0x87, 0, 0, 0x88);            /* 20 MHz, long */
    CHECK(rate_of(2) == 65000);
    frame(3, 0x1b, 0, 0, 0x08);                                     /* 1 Mbit/s */
    CHECK(rate_of(3) == 1000);
    frame(4, 0x87, 0, 0, 0x80);                                     /* a beacon */
    frame(5, 0x87, 0, 0, 0x48);                                     /* a data frame without data */
    CHECK(rate_of(4) == 0 && rate_of(5) == 0);
    for (i = 0; i < 7; i++) frame(2, 0x84, 0, 0, 0x88);             /* 7 of the last 15 at MCS 4: the median stays */
    CHECK(rate_of(2) == 65000);
    frame(2, 0x84, 0, 0, 0x88);
    CHECK(rate_of(2) == 39000);

    rxrate_exit();
    CHECK(packet_log == 0);
    puts(failed ? "rxrate: failed" : "rxrate: ok");
    return failed;
}
