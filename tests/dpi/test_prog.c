/* SPDX-License-Identifier: MIT */
/* test_prog.c - rmc-dpi.c's reading of packets, its refusals, its report; and the names of rmc-names.c. */
#define DPI_TEST
#include "../../src/dpi/rmc-dpi.c"

static int failed;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failed = 1; } } while (0)

static size_t packet(unsigned char *f, int v6, int proto, int sport, int dport, const void *pl, size_t n)
{
    size_t l4 = proto == 6 ? 20 : 8, head = v6 ? 40 : 20;
    unsigned char *ip = f + 14, *t = ip + head;
    memset(f, 0, 14 + head + l4);
    memcpy(f, "\2\0\0\0\0\1\2\0\0\0\0\x9", 12);
    put16(f + 12, v6 ? 0x86dd : 0x0800);
    if (v6) { ip[0] = 0x60; put16(ip + 4, (uint32_t)(l4 + n)); ip[6] = (unsigned char)proto; ip[8] = 0xfd; ip[23] = 9; ip[24] = 0xfd; ip[39] = 1; }
    else { ip[0] = 0x45; put16(ip + 2, (uint32_t)(20 + l4 + n)); ip[9] = (unsigned char)proto; memcpy(ip + 12, "\12\0\0\x9\12\0\0\1", 8); }
    put16(t, (uint32_t)sport); put16(t + 2, (uint32_t)dport);
    if (proto == 6) { put16(t + 4, 0x1234); put16(t + 6, 0xffff); put16(t + 8, 0xabcd); t[12] = 0x50; } else put16(t + 4, (uint32_t)(8 + n));
    memcpy(t + l4, pl, n);
    return 14 + head + l4 + n;
}

static size_t hello(unsigned char *b, const char *host, size_t before)
{
    size_t n = strlen(host), at = 0;
    memset(b, 0, 2000);
    b[0] = 0x16; b[1] = 3; b[2] = 1; b[5] = 1; at = 43; b[at++] = 32; at += 32; put16(b + at, 4); at += 6; b[at++] = 1; at++;
    put16(b + at, (uint32_t)(4 + before + 9 + n)); at += 2;
    put16(b + at, 51); put16(b + at + 2, (uint32_t)before); at += 4 + before;
    put16(b + at + 2, (uint32_t)(n + 5)); put16(b + at + 4, (uint32_t)(n + 3)); put16(b + at + 7, (uint32_t)n); memcpy(b + at + 9, host, n);
    return at + 9 + n;
}

static int sums_right(const unsigned char *f, size_t n, int v6)
{
    struct view v;
    if (look(f, n, 14, &v)) return 0;
    return l4_sum(&v, v.ip, v.l4, (size_t)(v.end - v.l4)) == 0 && (v6 || fold(add16(v.ip, 20, 0)) == 0);
}

/* A segment of a connection from port 5000 on, as the module hands it over; what the program answers: 0 dropped, 1 goes on. */
static int segment(const unsigned char *b, size_t at, size_t n, int port)
{
    unsigned char f[2100] = { 0 };
    struct dpi_msg h = { .kind = DPI_ASK, .dir = DPI_UP, .wlan = 32, .l2 = 14, .id = 7 };
    struct dpi_cmd c = { 0 };
    memcpy(f + 14, &h, sizeof h);
    n = packet(f + 14 + sizeof h, 0, 6, port, 443, b + at, n);
    put16(f + 14 + sizeof h + 14 + 20 + 4, 0xffff); put16(f + 14 + sizeof h + 14 + 20 + 6, 0xff00 + (uint32_t)at);
    if (at > 255) { put16(f + 14 + sizeof h + 14 + 20 + 4, 0); put16(f + 14 + sizeof h + 14 + 20 + 6, (uint32_t)at - 256); }
    CHECK(!ftruncate(proc_fd, 0) && !lseek(proc_fd, 0, SEEK_SET));
    take_frame(f, 14 + sizeof h + n);
    CHECK(pread(proc_fd, &c, sizeof c, 0) == sizeof c && c.op == DPI_VERDICT && c.id == 7);
    return (int)c.arg;
}

/* rmc-urlfilter: what it says of a host, after the answers that came too late. */
static void answer_as(int fd, const char *host, unsigned category)
{
    unsigned char r[0xd4] = { 0 };
    uint32_t sure = 90;
    struct sockaddr_un to = { .sun_family = AF_UNIX, .sun_path = "dpi-test.me" };
    memcpy(r + 8, &category, 4); memcpy(r + 0x20, &sure, 4); strcpy((char *)r + 0x94, host);
    CHECK(sendto(fd, r, sizeof r, 0, (struct sockaddr *)&to, sizeof to) == sizeof r);
}

int main(void)
{
    static const char q[] = "\x12\x34\1\0\0\1\0\0\0\0\0\1\3WwW\6TikTok\3com\0\0\1\0\1\0\0\x29\4\xd0\0\0\0\0\0\0";
    unsigned char f[2100], out[2100], b[2000];
    char host[HOST_MAX];
    struct view v;
    size_t n;

    for (int v6 = 0; v6 < 2; v6++) {
        n = packet(f, v6, 17, 5000, 53, q, sizeof q - 1);
        CHECK(!look(f, n, 14, &v) && !name_in(&v, host) && !strcmp(host, "www.tiktok.com"));
        n = refusal(&v, out);
        CHECK(n == (v6 ? 14u + 40 : 14u + 20) + 8 + 32 && sums_right(out, n, v6) && !memcmp(out, f + 6, 6) && !memcmp(out + 6, f, 6));
        CHECK(!look(out, n, 14, &v) && v.l4[1] == 53 && v.payload[2] == 0x81 && v.payload[3] == 0x83 && v.payload[5] == 1 && !v.payload[11] && v.payload[0] == 0x12);

        n = hello(b, "Www.Example.CO.nz", 40);
        n = packet(f, v6, 6, 5000, 443, b, n);
        CHECK(!look(f, n, 14, &v) && !name_in(&v, host) && !strcmp(host, "www.example.co.nz"));
        size_t payload = (size_t)(v.end - v.payload);
        n = refusal(&v, out);
        CHECK(sums_right(out, n, v6) && !look(out, n, 14, &v) && v.l4[13] == 0x14 && v.l4[4] == 0xab);
        uint32_t ack; memcpy(&ack, v.l4 + 8, 4); CHECK(ntohl(ack) == 0x1234ffffu + payload);
    }
    n = packet(f, 0, 6, 5000, 80, "GET /x HTTP/1.1\r\nA: b\r\nhost: Foo.Example:80\r\n\r\n", 47);
    CHECK(!look(f, n, 14, &v) && !name_in(&v, host) && !strcmp(host, "foo.example"));

    /* cut anywhere, or with any byte changed: no crash, nothing read beyond the end (run.sh builds a copy with a sanitizer) */
    for (int kind = 0; kind < 2; kind++) {
        size_t full = kind ? packet(f, 0, 6, 5000, 443, b, hello(b, "a.example", 10)) : packet(f, 0, 17, 5000, 53, q, sizeof q - 1);
        for (size_t cut = 0; cut <= full; cut++) {
            unsigned char *c = malloc(cut ? cut : 1);
            memcpy(c, f, cut);
            if (!look(c, cut, 14, &v)) { name_in(&v, host); refusal(&v, out); learn_answer(&v); }
            free(c);
        }
        for (unsigned i = 14; i < full; i++) for (int x = 0; x < 256; x += 5) {
            unsigned char *c = malloc(full);
            memcpy(c, f, full); c[i] = (unsigned char)x;
            if (!look(c, full, 14, &v)) { name_in(&v, host); refusal(&v, out); learn_answer(&v); }
            free(c);
        }
    }

    /* an answer with an alias; the flow to its address has the asked name */
    static const char a[] = "\x12\x34\x81\x80\0\1\0\2\0\0\0\0\3www\7youtube\3com\0\0\1\0\1\xc0\x0c\0\5\0\1\0\0\0\x9\0\10\4cdn1\1x\0\xc0\x2d\0\1\0\1\0\0\0\x9\0\4\1\2\3\4";
    n = packet(f, 0, 17, 53, 5000, a, sizeof a - 1);
    memcpy(f, "\2\0\0\0\0\x9", 6);
    CHECK(!look(f, n, 14, &v)); learn_answer(&v);
    struct dpi_key k = { .mac = { 2, 0, 0, 0, 0, 9 }, .proto = 6, .wlan = 32, .ip = { [10] = 0xff, 0xff, 1, 2, 3, 4 }, .port = { 1, 0xbb } };
    struct server *s;
    const struct app *app = app_of_flow(&k, &s);
    CHECK(app && !strcmp(app->name, "youtube"));
    k.ip[15] = 5; CHECK(!app_of_flow(&k, &s) && !s);

    CHECK(!app_of_host("notyoutube.com") && !strcmp(app_of_host("rr3---sn.googlevideo.com")->name, "youtube") && app_of_host("teams.microsoft.com")->class == CALL && !app_of_host("microsoft.com"));
    CHECK(!strcmp(site_of_host("a.b.stuff.co.nz"), "stuff.co.nz") && !strcmp(site_of_host("a.example.com"), "example.com") && !strcmp(site_of_host("example.com"), "example.com") && !strcmp(site_of_host("co.nz"), "co.nz") && !strcmp(site_of_host("local"), "local") && !strcmp(site_of_host("www.example.nz"), "example.nz"));
    unsigned char teams[16] = { [10] = 0xff, 0xff, 52, 115, 1, 1 };
    CHECK(!strcmp(app_of_server(teams, 1, 3480)->name, "ms_teams") && !app_of_server(teams, 1, 443)); teams[13] = 116; CHECK(!strcmp(app_of_server(teams, 1, 3480)->name, "stun"));

    /* the policies as the controller writes them */
    FILE *c = fopen("dpi-test.conf", "w");
    fputs("[policy]\nContent filter: Malware, SocialMedia;727a6111-0152-4cf4-0f7b-7c8434d7c4f9;4;2;56,14,;0;-;2;mask.icloud.com,mask-h2.icloud.com,;0;0;0;0;0;0;\n[policy_end]\n8c:0c:90:38:38:cc 727a6111-0152-4cf4-0f7b-7c8434d7c4f9 count prio-video\n8c:0c:90:38:38:c8 0 count\n", c);
    fclose(c);
    conf_path = "dpi-test.conf";
    CHECK(!load_config() && npolicies == 1 && !strcmp(policies[0].id, "727a6111-0152-4cf4-0f7b-7c8434d7c4f9") && policies[0].ncats == 2 && policies[0].cats[1] == 14 && policies[0].ndomains == 2);
    CHECK(nnets == 2 && !strcmp(nets[0].policy, policies[0].id) && nets[0].flags == 7 && nets[0].call_tos == TOS_VIDEO && nets[1].flags == DPI_COUNT && nets[0].bssid[5] == 0xcc);
    CHECK(is_blocked(policies[0].id, "mask.icloud.com") && !is_blocked(policies[0].id, "xmask.icloud.com") && !is_blocked("3", "mask.icloud.com"));

    /* a report, for the controller's decoder to read (printed by run.sh) */
    wlans[32].net = &nets[0]; strcpy(wlans[32].ssid, "home");
    proc_fd = open("/dev/null", O_WRONLY);
    struct dpi_flow fl = { k, 100, 2000 };
    add_use(&fl); fl.key.ip[15] = 4; add_use(&fl); add_use(&fl);
    CHECK(nuses == 2 && uses[1].down == 4000 && !strcmp(uses[0].app, "1.2.3.5") && !strcmp(uses[0].category, "Unknown"));
    report_path = "dpi-test.report"; write_report(); CHECK(!nuses && !access(report_path, R_OK));
    /* a full table goes out before its time, and what is too much soon after is left out: nobody gets another's */
    report_path = "dpi-test.full";
    fl.key.ip[12] = 9; fl.down = 7; fl.up = 0;
    for (int i = 0; i < USES; i++) { fl.key.ip[14] = (unsigned char)(i >> 8); fl.key.ip[15] = (unsigned char)i; add_use(&fl); }
    CHECK(nuses == USES && access(report_path, R_OK));
    fl.key.mac[5] = 10; add_use(&fl); CHECK(nuses == 1 && uses[0].mac[5] == 10 && uses[0].down == 7 && !access(report_path, R_OK));
    unlink(report_path);
    for (int i = 0; i < 2 * USES; i++) { fl.key.ip[14] = (unsigned char)(i >> 8); fl.key.ip[15] = (unsigned char)i; fl.key.mac[5] = (unsigned char)(20 + i % 2); add_use(&fl); }
    CHECK(nuses == USES && access(report_path, R_OK));
    for (int i = 0; i < USES; i++) CHECK(uses[i].down == 7);
    nuses = 0;

    /* a ClientHello of two segments, its name behind the key: the second is refused, once more too; another site's goes on */
    {
        unsigned char h[7000] = { 0 };
        wlans[32].net = &nets[0];
        close(proc_fd); proc_fd = open("dpi-test.proc", O_RDWR | O_CREAT | O_TRUNC, 0600);
        size_t whole = hello(h, "mask.icloud.com", 1500);
        put16(h + 3, (uint32_t)(whole - 5));
        CHECK(segment(h, 0, 1400, 5000) == 1 && segment(h, 1400, whole - 1400, 5000) == 0 && segment(h, 1400, whole - 1400, 5000) == 0);
        /* the name in the first one */
        size_t other = hello(b, "mask.icloud.com", 10);
        put16(b + 3, 1700);
        CHECK(segment(b, 0, 1400, 5001) == 0 && segment(b, 1400, 305, 5001) == 0 && other < 1400);
        /* cut within the name, and in three */
        CHECK(segment(h, 0, whole - 4, 5002) == 1 && segment(h, whole - 4, 4, 5002) == 0);
        CHECK(segment(h, 0, 600, 5003) == 1 && segment(h, 600, 600, 5003) == 1 && segment(h, 1200, whole - 1200, 5003) == 0);
        /* a segment without the one before it says nothing */
        CHECK(segment(h, 0, 600, 5004) == 1 && segment(h, 1200, whole - 1200, 5004) == 1);
        whole = hello(h, "mask.example.com", 1500); put16(h + 3, (uint32_t)(whole - 5));
        CHECK(segment(h, 0, 1400, 5000) == 1 && segment(h, 1400, whole - 1400, 5000) == 1 && segment(h, 1400, whole - 1400, 5000) == 1);
        /* longer than there is room for, and more connections than places */
        put16(h + 3, 16000);
        for (int i = 0; i < 40; i++) for (size_t at = 0; at < 6000; at += 1400) segment(h, at, 1400 - (size_t)i, 5100 + i % 20);
        close(proc_fd); proc_fd = open("/dev/null", O_WRONLY);
    }

    /* an answer of rmc-urlfilter that came too late is not the next site's */
    {
        struct sockaddr_un me = { .sun_family = AF_UNIX, .sun_path = "dpi-test.me" }, it = { .sun_family = AF_UNIX, .sun_path = "dpi-test.sock" };
        int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
        uint32_t cats[5];
        filter_sock = it.sun_path; ask_fd = socket(AF_UNIX, SOCK_DGRAM, 0);
        unlink(me.sun_path); unlink(it.sun_path);
        CHECK(!bind(fd, (struct sockaddr *)&it, sizeof it) && !bind(ask_fd, (struct sockaddr *)&me, sizeof me));
        for (int late = 0; late < 2; late++) {
            pid_t p = fork();
            if (!p) {
                unsigned char q[0xb8];
                CHECK(recv(fd, q, sizeof q, 0) == sizeof q);
                answer_as(fd, "late.example", 56);
                if (!late) answer_as(fd, (char *)q + 0x78, 14);
                _exit(failed);
            }
            int st, got = categories("asked.example", cats);
            uint32_t from = now_ms();
            CHECK(late ? !got : got == 1 && cats[0] == 14);
            CHECK(waitpid(p, &st, 0) == p && !st && now_ms() - from < 1000);
        }
        close(fd); close(ask_fd); ask_fd = -1;
    }

    /* a network that is gone from the configuration is turned off in the module */
    c = fopen("dpi-test.conf", "w"); fputs("8c:0c:90:38:38:c8 0 count\n", c); fclose(c);
    proc_fd = open("dpi-test.proc", O_RDWR | O_CREAT | O_TRUNC, 0600);
    CHECK(!load_config() && nnets == 1); find_networks(1);
    { struct dpi_cmd d[DPI_WLANS + 1]; CHECK(pread(proc_fd, d, sizeof d, 0) == DPI_WLANS * (ssize_t)sizeof *d && d[32].op == DPI_NET && d[32].id == 32 && !d[32].arg); }

    /* a network's guard has a line of its own, for one that is named before and one that is not */
    c = fopen("dpi-test.conf", "w"); fputs("8c:0c:90:38:38:c8 0 count\nguard 8c:0c:90:38:38:c8\nguard 8c:0c:90:38:38:cc\nguard x\n", c); fclose(c);
    CHECK(!load_config() && nnets == 2 && nets[0].flags == (DPI_COUNT | DPI_GUARD) && nets[1].flags == DPI_GUARD && nets[1].bssid[5] == 0xcc && !nets[1].policy[0]);

    /* a flash that does not take the list: three tries, then one a day; one that is busy or full: one an hour */
    writer_ended(1 << 8); CHECK(!write_after); writer_ended(9); CHECK(!write_after);
    writer_ended(1 << 8); CHECK(write_after - now_s() > 86390); writer_ended(1 << 8); CHECK(write_after - now_s() > 86390);
    writer_ended(0); CHECK(!write_after); writer_ended(1 << 8); CHECK(!write_after);
    writer_ended(2 << 8); CHECK(write_after - now_s() <= 3601);

    /* a kept list that is not whole is read again after an hour, or once another was written */
    c = fopen("dpi-test.kept", "w"); fputs("half a list\n", c); fclose(c);
    npolicies = 1; policies[0].ncats = 1; kept_path = "dpi-test.kept"; filter_file = "dpi-test.none";       /* rmc-urlfilter runs, without a list */
    CHECK(!access(filter_sock, F_OK));
    CHECK(!read_after); look_after_list(); CHECK(read_after && read_after - now_s() <= 3601);
    { uint32_t first = read_after; sleep(3); look_after_list(); CHECK(read_after == first); }
    writer_ended(0); CHECK(!read_after);
    puts(failed ? "FAILED" : "ok");
    return failed;
}
