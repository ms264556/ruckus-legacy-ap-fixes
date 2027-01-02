// SPDX-License-Identifier: MIT
/*
 * test_ftbridge.c - Crypto vector tests and end-to-end IPC+RFT1 proxy tests for rmc-ftbridge.
 */
#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "ftbridge_crypto.h"

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static uint32_t get_u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint16_t get_u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static void put_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put_u16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }

static int hex_to_bin(const char *hex, uint8_t *out, size_t max_len)
{
    size_t n = 0;
    while (hex[0] && hex[1]) {
        unsigned int v;
        if (sscanf(hex, "%02x", &v) != 1 || n >= max_len) return -1;
        out[n++] = (uint8_t)v;
        hex += 2;
    }
    return (int)n;
}

static void test_crypto_vectors(void)
{
    /* FIPS 197 AES-128 test vector */
    uint8_t key[16], pt[16], ct[16], exp[16];
    hex_to_bin("000102030405060708090a0b0c0d0e0f", key, 16);
    hex_to_bin("00112233445566778899aabbccddeeff", pt, 16);
    hex_to_bin("69c4e0d86a7b0430d8cdb78070b4c55a", exp, 16);
    ft_aes128_enc(key, pt, ct);
    assert(memcmp(ct, exp, 16) == 0);

    /* SHA-256("abc") */
    uint8_t dig[32], exp_sha[32];
    hex_to_bin("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", exp_sha, 32);
    ft_sha256((const uint8_t *)"abc", 3, dig);
    assert(memcmp(dig, exp_sha, 32) == 0);

    /* RFC 3610 AES-128-CCM packet vector #1 (tag 8, nonce 13, aad 8, pt 23) */
    uint8_t ckey[16], cnonce[13], caad[8], cplain[23], cout[31], cexp[31], cdec[23];
    hex_to_bin("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", ckey, 16);
    hex_to_bin("00000003020100a0a1a2a3a4a5", cnonce, 13);
    hex_to_bin("0001020304050607", caad, 8);
    hex_to_bin("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e", cplain, 23);
    hex_to_bin("588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0", cexp, 31);
    assert(ft_aes_ccm_encrypt(ckey, cnonce, caad, 8, cplain, 23, cout, 8) == 0);
    assert(memcmp(cout, cexp, 31) == 0);
    assert(ft_aes_ccm_decrypt(ckey, cnonce, caad, 8, cout, 31, cdec, 8) == 0);
    assert(memcmp(cdec, cplain, 23) == 0);
    cout[30] ^= 1;
    assert(ft_aes_ccm_decrypt(ckey, cnonce, caad, 8, cout, 31, cdec, 8) != 0);

    /* 16-byte tag roundtrip */
    {
        uint8_t aad[18] = "RFT1\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x00\x00\x00\x01";
        uint8_t msg[85], enc[85 + 16], dec[85];
        int i;
        for (i = 0; i < 85; i++) msg[i] = (uint8_t)(i * 3 + 7);
        assert(ft_aes_ccm_encrypt(ckey, cnonce, aad, 18, msg, 85, enc, 16) == 0);
        assert(ft_aes_ccm_decrypt(ckey, cnonce, aad, 18, enc, 85 + 16, dec, 16) == 0);
        assert(memcmp(dec, msg, 85) == 0);
    }
    printf("PASS test_crypto_vectors\n");
}

static int bind_unix(const char *path)
{
    struct sockaddr_un un;
    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    assert(fd >= 0);
    unlink(path);
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    strncpy(un.sun_path, path, sizeof(un.sun_path) - 1);
    assert(bind(fd, (const struct sockaddr *)&un, sizeof(un)) == 0);
    return fd;
}

static ssize_t recv_timeout(int fd, uint8_t *buf, size_t cap, int ms)
{
    struct timeval tv = { ms / 1000, (ms % 1000) * 1000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return recvfrom(fd, buf, cap, 0, NULL, NULL);
}

static void test_e2e_proto(const char *bin_path, int proto, size_t stride, uint16_t port)
{
    char dir[96], conf[128], hp_conf[128], gsock[128], hsock[128], fsock[128], real[160];
    int fd_g, fd_h, fd_f, fd_u;
    struct sockaddr_in dst;
    uint8_t sec[16], ctrl_mac[6] = { 0x02, 0x52, 0x4d, 0x43, 0x00, 0x18 };
    uint8_t sz_mac[6] = { 0xc8, 0xa6, 0x08, 0x11, 0xc8, 0xb0 };
    uint8_t zd_mac[6] = { 0x24, 0x79, 0x2a, 0x3d, 0x0d, 0x70 };
    uint8_t bssid[6] = { 0xc8, 0xa6, 0x08, 0x51, 0xc8, 0xb0 };
    uint8_t sta[6] = { 0xa0, 0x47, 0xd7, 0x5f, 0x33, 0x54 };
    uint8_t mdid[2] = { 0x77, 0x77 };
    uint8_t xxkey[32], r0_n[16], r1[32], r1_n[16], buf[2048];
    FILE *f;
    pid_t pid;
    ssize_t n;
    int i, status;
    struct stat st;

    for (i = 0; i < 16; i++) sec[i] = (uint8_t)(0x10 + i);
    for (i = 0; i < 32; i++) xxkey[i] = (uint8_t)(0xa0 + i);

    snprintf(dir, sizeof(dir), "/tmp/ftb_test_%d_%d", (int)getpid(), proto);
    assert(mkdir(dir, 0755) == 0);
    snprintf(conf, sizeof(conf), "%s/ftbridge.conf", dir);
    snprintf(hp_conf, sizeof(hp_conf), "%s/hostapd.conf.wlan0", dir);
    snprintf(gsock, sizeof(gsock), "%s/ftroamd_ipc", dir);
    snprintf(hsock, sizeof(hsock), "%s/ftroam_ipc.wlan0", dir);
    snprintf(fsock, sizeof(fsock), "%s/ftroamd_ipc.wlan0", dir);

    f = fopen(conf, "w"); assert(f);
    fprintf(f, "controller_mac=02524d430018\nft_secret=101112131415161718191a1b1c1d1e1f\n"
               "ap_mac=c8a60811c8b0\npeer=127.0.0.1\nproto=%d\n", proto);
    fclose(f);

    f = fopen(hp_conf, "w"); assert(f);
    fprintf(f, "interface=wlan0\nssid=mixed-ft\nieee80211r=1\nmobility_domain=%u\n", (unsigned)get_u16(mdid));
    fclose(f);

    fd_g = bind_unix(gsock);
    fd_h = bind_unix(hsock);
    fd_f = bind_unix(fsock);

    fd_u = socket(AF_INET, SOCK_DGRAM, 0); assert(fd_u >= 0);
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons((uint16_t)(port + 1));
    assert(bind(fd_u, (const struct sockaddr *)&dst, sizeof(dst)) == 0);

    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        char pstr[16];
        snprintf(pstr, sizeof(pstr), "%u", (unsigned)port);
        execl(bin_path, bin_path, "-c", conf, "-r", dir, "-P", pstr, "-d", "2", "-f", (char *)NULL);
        _exit(127);
    }

    /* 1. Verify initial augmented Local NBR message reaches hostapd with controller_mac */
    n = recv_timeout(fd_h, buf, sizeof(buf), 2000);
    assert(n == 1460 && get_u32(buf) == 1 && get_u32(buf + 4) == 1460 && get_u32(buf + 1456) == 1);
    assert(memcmp(buf + 16, ctrl_mac, 6) == 0);

    /* 2. Send WLAN_CONFIG to global ftroamd_ipc to set BSSID */
    {
        struct sockaddr_un un;
        uint8_t wc[96];
        memset(wc, 0, sizeof(wc));
        put_u32(wc + 0, 0);
        put_u32(wc + 4, sizeof(wc));
        strcpy((char *)(wc + 8), "wlan0");
        memcpy(wc + 25, bssid, 6);
        memcpy(wc + 31, mdid, 2);
        memcpy(wc + 33, "mixed-ft", 8);
        put_u32(wc + 68, 8);
        memset(&un, 0, sizeof(un));
        un.sun_family = AF_UNIX;
        strncpy(un.sun_path, gsock, sizeof(un.sun_path) - 1);
        assert(sendto(fd_h, wc, sizeof(wc), 0, (const struct sockaddr *)&un, sizeof(un)) == (ssize_t)sizeof(wc));
        n = recv_timeout(fd_g, buf, sizeof(buf), 2000);
        assert(n == (ssize_t)sizeof(wc) && get_u32(buf) == 0);
    }

    /* 3. Drain initial SYNC_REQ on UDP, then send encrypted RFT1 FT_MSG_KEY -> expect PMKR1_UPDATE on hostapd */
    dst.sin_port = htons(port);
    {
        uint8_t pt[85], pkt[18 + 85 + 16];
        uint32_t wall = (uint32_t)time(NULL);
        memset(pt, 0, sizeof(pt));
        pt[0] = 1;
        put_be32(pt + 1, wall);
        memcpy(pt + 5, sta, 6);
        memcpy(pt + 11, mdid, 2);
        pt[13] = 4; /* FT-PSK */
        pt[14] = 8;
        put_u16(pt + 15, 0); /* be16 below */
        pt[15] = 0; pt[16] = 20;
        put_be32(pt + 17, 1800);
        memcpy(pt + 21, "mixed-ft", 8);
        memcpy(pt + 53, xxkey, 32);

        memcpy(pkt, "RFT1", 4); pkt[4] = 1;
        memcpy(pkt + 5, zd_mac, 6);
        pkt[11] = 9; pkt[12] = 8; pkt[13] = 7;
        put_be32(pkt + 14, 1);
        assert(ft_aes_ccm_encrypt(sec, pkt + 5, pkt, 18, pt, sizeof(pt), pkt + 18, 16) == 0);
        assert(sendto(fd_u, pkt, sizeof(pkt), 0, (const struct sockaddr *)&dst, sizeof(dst)) == (ssize_t)sizeof(pkt));

        assert(ft_derive_r1(xxkey, (const uint8_t *)"mixed-ft", 8, mdid, ctrl_mac, 6, bssid, sta, r0_n, r1, r1_n) == 0);
        n = recv_timeout(fd_h, buf, sizeof(buf), 2000);
        assert(n == (ssize_t)(88 + stride));
        assert(get_u32(buf) == 3 && get_u32(buf + 84) == 1);
        assert(memcmp(buf + 8, sta, 6) == 0);
        assert(memcmp(buf + 20, ctrl_mac, 6) == 0 && get_u32(buf + 76) == 6);
        assert(memcmp(buf + 88 + 36, r1, 32) == 0);
        assert(memcmp(buf + 88 + (proto == 61 ? 104 : 68), r1_n, 16) == 0);
        {
            uint32_t got_exp = get_u32(buf + 88 + (proto == 61 ? 124 : proto == 52 ? 88 : 200));
            assert(got_exp >= wall + 1790 && got_exp <= wall + 1810);
        }
    }

    /* 4. Simulate hostapd sending PMKR1_UPDATE with [controller_mac, real_sz_nbr] -> strips ctrl, emits FT_MSG_PMKR1 */
    {
        struct sockaddr_un un;
        uint8_t msg[88 + 2 * 204];
        size_t total = 88 + 2 * stride;
        uint8_t real_nbr[6] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 };
        const char *sz_r0kh = "C8-A6-08-51-C8-B0";
        uint32_t exp_ts = (uint32_t)time(NULL) + 900;
        memset(msg, 0, sizeof(msg));
        put_u32(msg + 0, 3);
        put_u32(msg + 4, (uint32_t)total);
        memcpy(msg + 8, sta, 6);
        memcpy(msg + 14, bssid, 6);
        memcpy(msg + 20, sz_r0kh, 17);
        memcpy(msg + 68, ctrl_mac, 6);
        put_u32(msg + 76, 17);
        put_u32(msg + 80, 0);
        put_u32(msg + 84, 2);

        /* Entry 0: controller_mac */
        memcpy(msg + 88, ctrl_mac, 6);
        memcpy(msg + 88 + 36, r1, 32);
        if (proto == 61) {
            put_u32(msg + 88 + 100, 32);
            memcpy(msg + 88 + 104, r1_n, 16);
            put_u16(msg + 88 + 120, 20);
            put_u32(msg + 88 + 124, exp_ts);
        } else if (proto == 52) {
            memcpy(msg + 88 + 68, r1_n, 16);
            put_u16(msg + 88 + 84, 20);
            put_u32(msg + 88 + 88, exp_ts);
        } else {
            memcpy(msg + 88 + 68, r1_n, 16);
            put_u16(msg + 88 + 84, 20);
            put_u32(msg + 88 + 200, exp_ts);
        }
        /* Entry 1: real SZ neighbor */
        memcpy(msg + 88 + stride, real_nbr, 6);

        memset(&un, 0, sizeof(un));
        un.sun_family = AF_UNIX;
        strncpy(un.sun_path, fsock, sizeof(un.sun_path) - 1);
        assert(sendto(fd_h, msg, total, 0, (const struct sockaddr *)&un, sizeof(un)) == (ssize_t)total);

        /* Real ftroamd must receive ONLY Entry 1 (real_sz_nbr) */
        n = recv_timeout(fd_f, buf, sizeof(buf), 2000);
        assert(n == (ssize_t)(88 + stride));
        assert(get_u32(buf + 84) == 1 && memcmp(buf + 88, real_nbr, 6) == 0);
    }

    /* 5. Clean SIGTERM must restore every socket path and leave zero .rmc_real files */
    assert(kill(pid, SIGTERM) == 0);
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
    snprintf(real, sizeof(real), "%s.rmc_real", hsock);
    assert(stat(real, &st) != 0);
    assert(stat(hsock, &st) == 0 && S_ISSOCK(st.st_mode));
    snprintf(real, sizeof(real), "%s.rmc_real", fsock);
    assert(stat(real, &st) != 0);
    snprintf(real, sizeof(real), "%s.rmc_real", gsock);
    assert(stat(real, &st) != 0);

    close(fd_g); close(fd_h); close(fd_f); close(fd_u);
    unlink(conf); unlink(hp_conf); unlink(gsock); unlink(hsock); unlink(fsock);
    rmdir(dir);
    (void)sz_mac;
    printf("PASS test_e2e_proto(%d, stride=%zu)\n", proto, stride);
}

int main(int argc, char **argv)
{
    test_crypto_vectors();
    if (argc >= 2) {
        test_e2e_proto(argv[1], 61, 128, 22239);
        test_e2e_proto(argv[1], 52, 92, 22241);
        test_e2e_proto(argv[1], 36, 204, 22243);
    }
    printf("ALL FTBRIDGE TESTS PASSED\n");
    return 0;
}
