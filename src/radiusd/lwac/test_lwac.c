// SPDX-License-Identifier: MIT
/*
 * test_lwac.c - Host unit tests for lwac crypto, wire framing, SysInfo patching, cache, and proxy/offline state machine.
 * Uses exact captured vectors from RuckusMiniController.Tests (LwappAcJoinTests, LwappControlCcmTests, ZoneDirectorSaeTests).
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sys/wait.h>
#include <unistd.h>

#include "utils/includes.h"
#include "utils/common.h"
#include "utils/wpabuf.h"
#include "radius/radius.h"
#include "lwac.h"

static int hex_to_bin(const char *hex, uint8_t *out, size_t max_len)
{
    size_t n = 0;
    while (hex[0] && hex[1]) {
        unsigned int v;
        if (sscanf(hex, "%02x", &v) != 1 || n >= max_len)
            return -1;
        out[n++] = (uint8_t)v;
        hex += 2;
    }
    return (int)n;
}

static void bin_to_hex(const uint8_t *in, size_t len, char *out)
{
    size_t i;
    for (i = 0; i < len; i++)
        sprintf(out + i * 2, "%02x", in[i]);
    out[len * 2] = '\0';
}

static void check_hex(const char *name, const uint8_t *got, size_t len, const char *expect)
{
    char buf[512];
    bin_to_hex(got, len, buf);
    if (strcmp(buf, expect) != 0) {
        fprintf(stderr, "FAIL %s:\n  got: %s\n  exp: %s\n", name, buf, expect);
        exit(1);
    }
}

/* ---- Test 1: LwappAcJoinTests vectors ---- */
static void test_lwapp_join(void)
{
    const char *sec_info_hex = "050603040406e0c7c196ea45cf5bc4a5e5873778885e2b1b6d2e0ddce56fe468aa9c08b3571d";
    const char *sid_hex = "9e8f93b5";
    const char *jr_hex =
        "040000590000030100519e8f93b5030010001e00000a0501000000011a0202000002000700bc24119251a0040002000604000201052d00049e8f93b56f0010d0f1b1fec475a5514244610f803e6d70050009523631304e6f4c696423000100";
    const char *jresp_hex =
        "0400005b0000040100539e8f93b5010004000000002d00049e8f93b58f00040ade01a16c001022e7ebb591e21c5907ecb39e3cbb47f7030010000000000a0501000000011a000000006d0015029dde272fa05af93240f098b6bbe3b56a00000000";
    const char *jack_hex =
        "0400003a0000050200329e8f93b52d00049e8f93b56b0010cdacb664baac5351cd2a02e24daabbda6d001502cfd202c7d5efab51b91c6baa318730b300000000";
    const char *jcfm_hex =
        "0400002700000602001f9e8f93b52d00049e8f93b56d001502f61a10f323b4ab217c0ad3881f927b3000000000";

    uint8_t sec_info[64], psk[32], sid[4], ap_mac[6] = { 0xc8,0x08,0x73,0x15,0x86,0xe0 };
    uint8_t ac_mac[6] = { 0xbc,0x24,0x11,0x92,0x51,0xa0 }, rk0[32];
    uint8_t jr[256], jresp[256], jack[256], jcfm[256];
    uint8_t anonce_wire[16], anonce_raw[16], xnonce[16], wnonce_wire[16];
    struct lwac_keys keys;
    int jr_len, jresp_len, jack_len, jcfm_len;

    assert(hex_to_bin(sec_info_hex, sec_info, sizeof(sec_info)) == 38);
    assert(hex_to_bin(sid_hex, sid, 4) == 4);
    assert(lwac_auto_psk_recover(sec_info, 38, psk) == 0);
    assert(lwac_compute_rk0(psk, 32, sid, ap_mac, ac_mac, rk0) == 0);

    jr_len = hex_to_bin(jr_hex, jr, sizeof(jr));
    jresp_len = hex_to_bin(jresp_hex, jresp, sizeof(jresp));
    jack_len = hex_to_bin(jack_hex, jack, sizeof(jack));
    jcfm_len = hex_to_bin(jcfm_hex, jcfm, sizeof(jcfm));
    assert(jr_len > 0 && jresp_len > 0 && jack_len > 0 && jcfm_len > 0);

    assert(lwac_verify_psk_mic(jresp, (size_t)jresp_len, rk0 + 16) == 1);

    /* Parse TLVs properly for XNonce (111), ANonce (108), WNonce (107) */
    {
        size_t p;
        int got_x = 0, got_a = 0, got_w = 0;
        for (p = LWAC_CTRL_HDR_LEN; p + 3 <= (size_t)jr_len; ) {
            uint8_t t = jr[p]; uint16_t l = lw_be16(jr + p + 1);
            if (t == 111 && l == 16) { memcpy(xnonce, jr + p + 3, 16); got_x = 1; }
            p += 3 + l;
        }
        for (p = LWAC_CTRL_HDR_LEN; p + 3 <= (size_t)jresp_len; ) {
            uint8_t t = jresp[p]; uint16_t l = lw_be16(jresp + p + 1);
            if (t == 108 && l == 16) { memcpy(anonce_wire, jresp + p + 3, 16); got_a = 1; }
            p += 3 + l;
        }
        for (p = LWAC_CTRL_HDR_LEN; p + 3 <= (size_t)jack_len; ) {
            uint8_t t = jack[p]; uint16_t l = lw_be16(jack + p + 1);
            if (t == 107 && l == 16) { memcpy(wnonce_wire, jack + p + 3, 16); got_w = 1; }
            p += 3 + l;
        }
        assert(got_x && got_a && got_w);
    }
    assert(lwac_aes_ecb_dec16(rk0, anonce_wire, anonce_raw) == 0);
    assert(lwac_derive_session_keys(psk, 32, sid, ap_mac, ac_mac, anonce_raw, xnonce, wnonce_wire, &keys) == 0);

    assert(lwac_verify_psk_mic(jack, (size_t)jack_len, keys.mic_key) == 1);
    assert(lwac_verify_psk_mic(jcfm, (size_t)jcfm_len, keys.mic_key) == 1);

    /* Auto-PSK wrap/unwrap round-trip */
    {
        uint8_t p1[32], si[38], p2[32];
        assert(lwac_auto_psk_generate(p1, si) == 0);
        assert(lwac_auto_psk_recover(si, 38, p2) == 0);
        assert(memcmp(p1, p2, 32) == 0);
    }
    printf("PASS test_lwapp_join\n");
}

/* ---- Test 2: LwappControlCcmTests round-trip ---- */
static void test_lwapp_ccm(void)
{
    const char *sec_info_hex = "0101040506019146e0793bea7d977284533ddcc454b0ad634944ea164539dee0a7d8cba32642";
    const char *xnonce_hex = "4196927177f7be8f8b74ef79097bb539";
    const char *anonce_wire_hex = "24b010c99dfe6d4fd8d1ae89a110d1db";
    const char *wnonce_wire_hex = "c86f7eee28c4be791882742e7a26ceb8";
    const char *hdr_hex = "0a04048324c178af";
    const char *body_hex =
        "b07813dbdc14672e1dacb54191101cfd34c923d6a32cd3f47cf2353d6ff1a0a7ec9f9779044e0ba09279b5e3dc56e0c7"
        "119801c6b61809e667791e8281cc0738980fdc9d2db36180d8c5fa00f1967301b50fd7c3216b76b09aed538895bfa4b9"
        "38203a282774ab8cf26c98ddbedc7b7ec555b2e4233a32b303b449c8b9c3eb72526685b1c50cd056fb435c992e06ec2e"
        "0c788061653c4096978e337bbae478ae162f63581f97e1eebcfeef98891d72e4ddad55980eaaef18c884ad4a51de60a1"
        "a2039d51059a3dc4b7cf6553c9b55a6699bda66079dcda2a54b310a93e5bd76bef6ebf9f7a0e6e5ec230b6d2653ff7f2"
        "127d1d83fa29734547eff6dbe1426d1356dcd4aa0e863af8633f871cf1a9a5422a7abd3bbab0812e97d172e24ae0d27e"
        "912ab78cc6e25d334219a03ca21936f3cc95285cd3e62b8475026fc20326c798e63e2c08dda155a6d53abb41b720313b"
        "801a339377e0eb493f0d18f9053d3d00fb6e1559067a6ba77032ad1820ec4f3821855440bc3ca9a46600e2249a4d3300"
        "cf0c1e96bb98fdf5fd172bf962869a06f198d0cb33cb7b38b49a13206b84a240814859e7def0f1d3fb99126ea840fcee"
        "633a65fc1057285229ff5f3df9e1acb9c592cbd558314f84c0a30049a1af56c3ef07ba20f5fecebcc7c70c0d94f666fa"
        "4b1ba47ad8e90bff7e373ea46f906d1cd47b75439c9b868c6c1823953583291205c16589a1f157b32fefcf6e70cac804"
        "81f47370ff8640abdf94bec2ab7cd4e6529ec809fc7e68fa10c9b4a4d7fe25930fe68f858bcd894da85596946046fac8"
        "759af72d80ad1087eb2737a35e645911f77c02ca5727e65bcef020718fbf3c359be1c28b1f23ce4eb6e632885cc7e58a"
        "af62dae3b0ce8a83a39e6577d2b0675d4e7066b81785deaae278c25f9b97242a428904a5f5c1a6cfbf0ae01f66077988"
        "160a94c287a0b3c8f2c8d7ad96879e59f2f70bcdffd067634805a2c5b100d29849459ca3141ea296abafc43694af6a3f"
        "564c8e5b06bba7457be1485bf167b1e7b00664e37f612203d0487fa9ffde4529c22bd6007b0efab8de43e7bdaa67f680"
        "86db0a924f934137a5b7fa5cfabde88266f4031f1eeccefb40f81ce4b44d09dbea790418b0e4c45c86186c2fbb525af0"
        "74e8dafd56382460893c5e7b875d8367d4f937e00cbe38106d15bf5d65d475c7c03e41e5c096b04a4cff01877a3c0615"
        "625c32a4390e823a48b2310cab474ff588b0b86ceca1a2259a0b97603d802587acb45571e22bd89addecb8841cd44613"
        "264f45f62f7c381ddb59f83c34de4dac86ea3b7e739d581c3f13cdbd297396e1008182be7c24d8b3926cc755264dfbf5"
        "99e53e94fda254ce9cfaab9b9a8f58dad5c7ebf82006dfc93a9f7872b76509975d991cad0c212189bb67d54a8da5c7c5"
        "eb7be6551829943b1f2c12acf0436408cf7a93de7750a31b1f1177c66dce04ea85454fd4248c0a8cd957f5a705470f08"
        "2aad2243fbd5145493c2444b2eeb0681f688c886c0afdec32ba0080b894e88bdfb53120014b560b62ead422e01f56d53"
        "c27ee6ed97a2b3b03fc8d8b1b4fef16a89b4660d602e4864886b910ed423d515be0cd99e400fb16ea66d331d1cf2dc27c910dc";

    uint8_t sec_info[38], psk[32], sid[4] = { 0x24, 0xc1, 0x78, 0xaf };
    uint8_t ap_mac[6] = { 0xc8,0x08,0x73,0x15,0x86,0xe0 }, ac_mac[6] = { 0xe6,0x66,0xce,0xff,0x66,0x91 };
    uint8_t xnonce[16], anonce_wire[16], anonce_raw[16], wnonce_wire[16], rk0[32];
    uint8_t aad[8], body[1200], plain[1200], reenc[1200];
    struct lwac_keys keys;
    int blen;

    assert(hex_to_bin(sec_info_hex, sec_info, 38) == 38);
    assert(hex_to_bin(xnonce_hex, xnonce, 16) == 16);
    assert(hex_to_bin(anonce_wire_hex, anonce_wire, 16) == 16);
    assert(hex_to_bin(wnonce_wire_hex, wnonce_wire, 16) == 16);
    assert(hex_to_bin(hdr_hex, aad, 8) == 8);
    blen = hex_to_bin(body_hex, body, sizeof(body));
    assert(blen == 1155);

    assert(lwac_auto_psk_recover(sec_info, 38, psk) == 0);
    assert(lwac_compute_rk0(psk, 32, sid, ap_mac, ac_mac, rk0) == 0);
    assert(lwac_aes_ecb_dec16(rk0, anonce_wire, anonce_raw) == 0);
    assert(lwac_derive_session_keys(psk, 32, sid, ap_mac, ac_mac, anonce_raw, xnonce, wnonce_wire, &keys) == 0);

    lw_put_be16(aad + 2, (uint16_t)(blen - 12));
    assert(lwac_aes_ccm_decrypt(keys.mic_key, keys.ccm_nonce, aad, 8, body, (size_t)blen, plain, 12) == 0);
    assert(lwac_aes_ccm_encrypt(keys.mic_key, keys.ccm_nonce, aad, 8, plain, (size_t)(blen - 12), reenc, 12) == 0);
    assert(memcmp(body, reenc, (size_t)blen) == 0);
    printf("PASS test_lwapp_ccm\n");
}

/* ---- Test 3: ZoneDirectorSaeTests IEEE 802.11-2020 Annex J.10 vectors ---- */
static void test_sae_vectors(void)
{
    uint8_t m1[6], m2[6], rand_s[32], mask[32], peer[98], pwe[64], sc[32], el[64], k[32];
    uint8_t kck[32], pmk[32], pmkid[16], commit_buf[98];
    uint8_t pt[64], h2e_pwe[64], h1[6], h2[6];

    hex_to_bin("4d3f2fffe387", m1, 6);
    hex_to_bin("a5d8aa958e3c", m2, 6);
    hex_to_bin("992465fd3daa3c60aa6565b7f62a2a7f2e12dd12f198faf4fbed89d7ff1ace94", rand_s, 32);
    hex_to_bin("9507a90f777a044d6a0830b91ea3d5dd70bece44e1acffb86983b5e1bf9fb322", mask, 32);
    hex_to_bin(
        "1300591b96f3397fb945100848e7b550543b6720d88337ee93fc49fd6df7e08b5223e71b9bb048d3873f20556953a96c"
        "91536fd8ee6ca9b4a68a148b056a909be03e83ae208f60f8ef5537858074db06687032399862999b511e0a1552a5fea317c2",
        peer, 98);

    assert(lwac_sae_hunt_and_peck(m1, m2, (const uint8_t *)"mekmitasdigoat", 14, pwe) == 0);
    assert(lwac_sae_commit(pwe, rand_s, mask, sc, el) == 0);
    commit_buf[0] = 0x13; commit_buf[1] = 0x00;
    memcpy(commit_buf + 2, sc, 32);
    memcpy(commit_buf + 34, el, 64);
    check_hex("SAE H&P commit", commit_buf, 98,
        "13002e2c0f0db52440ad146d967114ce005ce1eab0aa2c2e5c2871b774f6c2575c65d5ad9e00829707aa36ba8b859738"
        "fc961d08243505f47c035376d7ac4bc8d7b95083bf43827d0fc31ed778dd3671fd21a46d1091d64b6f9a1e1272621325dbe1");

    assert(lwac_sae_shared_secret(pwe, rand_s, peer + 2, peer + 34, k) == 0);
    assert(lwac_sae_derive_keys(k, sc, peer + 2, NULL, 0, kck, pmk, pmkid) == 0);
    check_hex("SAE KCK", kck, 32, "1e733f6d9bd53256287304338831b09a39406d121017073a5c30db36f36cb81a");
    check_hex("SAE PMK", pmk, 32, "4e4dfab1a2dd8ac1a91790f953faaa452ae5c6873ab75b63605ba663f8a7fe59");
    check_hex("SAE PMKID", pmkid, 16, "8747a600eea3f9f22475df58ca1e5498");

    /* H2E vector */
    hex_to_bin("00095b66ec1e", h1, 6);
    hex_to_bin("000b6bd90246", h2, 6);
    assert(lwac_sae_derive_pt((const uint8_t *)"byteme", 6,
                              (const uint8_t *)"mekmitasdigoat", 14,
                              (const uint8_t *)"psk4internet", 12, pt) == 0);
    assert(lwac_sae_pwe_from_pt(pt, h1, h2, h2e_pwe) == 0);
    check_hex("SAE H2E PWE", h2e_pwe, 64,
        "c93049b9e64000f848201649e999f2b5c22dea69b5632c9df4d633b8aa1f6c1e"
        "73634e94b53d82e7383a8d258199d9dc1a5ee8269d060382ccbf33e614ff59a0");
    printf("PASS test_sae_vectors\n");
}

/* ---- Test 4: Discovery Response, SysInfo keep_ac rewrite, cache & frag ---- */
static void test_framing_and_cache(void)
{
    struct lwac_sb sb;
    uint8_t out[512];
    size_t out_len = 0;
    uint32_t peer_ip = 0x0212fea9u; /* 169.254.18.2 LE */
    int has_145 = 0;
    size_t p;

    static const uint8_t exp_types[9] = { 2, 6, 31, 99, 104, 142, 3, 144, 145 };
    static const uint16_t exp_lens[9] = { 7, 18, 4, 6, 46, 18, 16, 4, 16 };
    static const uint8_t exp_ac_desc[18] = {
        0x03, 0,0,0, 0,0,0,0, 0,0,0, 0x0f, 0xa0, 0,0,0, 0x05, 0
    };
    static const uint8_t exp_vnd_hdr[8] = { 0x00, 0x16, 0x81, 0x68, 0x00, 0x08, 0x00, 0x26 };
    static const uint8_t exp_ipv6_ctrl[18] = { 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0, 1 };
    static const uint8_t zero16[16] = {0};
    const uint8_t peer_ip_bytes[4] = { 169, 254, 18, 2 };
    int idx = 0;

    memset(&sb, 0, sizeof(sb));
    sb.ap_ver[0] = 10; sb.ap_ver[1] = 5; sb.ap_ver[2] = 1; sb.ap_ver[3] = 0;
    lw_put_be32(sb.ap_ver + 4, 282);
    sb.sid[0] = 0xfe; sb.sid[1] = 0x96; sb.sid[2] = 0x65; sb.sid[3] = 0x8c;
    sb.ac_mac[0] = 0x02; sb.ac_mac[1] = 0x52; sb.ac_mac[2] = 0x4d;
    sb.ac_mac[3] = 0x43; sb.ac_mac[4] = 0x00; sb.ac_mac[5] = 0x02;
    memset(sb.sec_info, 0xab, sizeof(sb.sec_info));
    memcpy(&peer_ip, peer_ip_bytes, 4);
    assert(lwac_build_disc_resp(&sb, 7, sb.sid, peer_ip, out, sizeof(out), &out_len) == 0);
    assert(out[0] == LWAPP_CTRL_FLAGS && out[1] == 0 && out[4] == 0 && out[5] == 0);
    assert(out[6] == LWAPP_MSG_DISC_RESP && out[7] == 7);
    assert(lw_be16(out + 2) == out_len - 6);
    assert(lw_be16(out + 8) == out_len - LWAC_CTRL_HDR_LEN);
    assert(memcmp(out + 10, sb.sid, 4) == 0);
    p = LWAC_CTRL_HDR_LEN;
    while (p + 3 <= out_len) {
        uint8_t t = out[p];
        uint16_t l = lw_be16(out + p + 1);
        const uint8_t *v = out + p + 3;
        assert(idx < 9 && t == exp_types[idx] && l == exp_lens[idx]);
        if (t == 2) { assert(v[0] == 0 && memcmp(v + 1, sb.ac_mac, 6) == 0); }
        else if (t == 6) { assert(memcmp(v, exp_ac_desc, 18) == 0); }
        else if (t == 31) { assert(memcmp(v, "lwac", 4) == 0); }
        else if (t == 99) { assert(memcmp(v, peer_ip_bytes, 4) == 0 && v[4] == 0 && v[5] == 1); }
        else if (t == 104) { assert(memcmp(v, exp_vnd_hdr, 8) == 0 && memcmp(v + 8, sb.sec_info, 38) == 0); }
        else if (t == 142) { assert(memcmp(v, exp_ipv6_ctrl, 18) == 0); }
        else if (t == 3) { assert(memcmp(v, zero16, 4) == 0 && memcmp(v + 4, sb.ap_ver, 8) == 0 && memcmp(v + 12, zero16, 4) == 0); }
        else if (t == 144) { assert(memcmp(v, peer_ip_bytes, 4) == 0); }
        else if (t == 145) { assert(memcmp(v, zero16, 16) == 0); has_145 = 1; }
        p += 3 + l;
        idx++;
    }
    assert(idx == 9 && p == out_len && has_145 == 1);

    /* ZD 9.12.3 omits elem 145 */
    sb.ap_ver[0] = 9; sb.ap_ver[1] = 12; sb.ap_ver[2] = 3;
    has_145 = 0;
    assert(lwac_build_disc_resp(&sb, 1, sb.sid, peer_ip, out, sizeof(out), &out_len) == 0);
    p = LWAC_CTRL_HDR_LEN;
    while (p + 3 <= out_len) {
        if (out[p] == 145) has_145 = 1;
        p += 3 + lw_be16(out + p + 1);
    }
    assert(has_145 == 0);

    /* SysInfo 0x550/0x551 rewrite */
    {
        uint8_t blk[3 + 4 + 4 + 0x600];
        memset(blk, 0, sizeof(blk));
        blk[0] = 104;
        lw_put_be16(blk + 1, (uint16_t)(sizeof(blk) - 3));
        blk[3] = 0x00; blk[4] = 0x16; blk[5] = 0x81; blk[6] = 0x68;
        lw_put_be16(blk + 7, 0x000a);
        lw_put_be16(blk + 9, 0x600);
        blk[7 + 0x550] = 1;
        blk[7 + 0x551] = 0;
        assert(lwac_patch_sysinfo_keep_ac(blk, sizeof(blk), LWAC_PROF_ZD1051) == 1);
        assert(blk[7 + 0x550] == 0 && blk[7 + 0x551] == 1);
    }

    /* Cache save/load round-trip */
    {
        struct lwac_cache c1, c2;
        uint8_t cfg[32], wbuf[20];
        int changed = 0, gtk_only = 0;
        memset(&c1, 0, sizeof(c1));
        memset(cfg, 0x42, sizeof(cfg));
        memset(wbuf, 0x11, sizeof(wbuf));
        c1.profile = LWAC_PROF_ZD1012;
        assert(lwac_cache_set_cfg_resp(&c1, cfg, sizeof(cfg)) == 1);
        assert(lwac_cache_set_cfg_resp(&c1, cfg, sizeof(cfg)) == 0);
        assert(lwac_cache_upsert_wlan(&c1, 0, 1, wbuf, sizeof(wbuf), &changed, &gtk_only) == 0);
        assert(changed == 1);
        assert(lwac_cache_save(&c1, "/tmp/test_lwac.cache") == 0);
        assert(lwac_cache_load(&c2, "/tmp/test_lwac.cache") == 0);
        assert(c2.valid == 1 && c2.cfg_resp_len == sizeof(cfg) && c2.wlans[0].used == 1);
        remove("/tmp/test_lwac.cache");
    }
    printf("PASS test_framing_and_cache\n");
}

/* ---- Test 5: Simulated end-to-end proxy, GTK sync, offline WPA2 4-way, and zero-drop reconnect ---- */
struct sim_ctx {
    uint8_t last_sb_ctrl[2048];
    size_t last_sb_ctrl_len;
    int sb_ctrl_cnt;
    uint8_t last_sb_data[2048];
    size_t last_sb_data_len;
    int sb_data_cnt;
    uint8_t last_nb_ctrl[2048];
    size_t last_nb_ctrl_len;
    int nb_ctrl_cnt;
};

static int sim_sb_send(void *ctx, int is_data, const uint8_t *buf, size_t len)
{
    struct sim_ctx *sc = ctx;
    if (is_data) {
        assert(len <= sizeof(sc->last_sb_data));
        memcpy(sc->last_sb_data, buf, len);
        sc->last_sb_data_len = len;
        sc->sb_data_cnt++;
    } else {
        assert(len <= sizeof(sc->last_sb_ctrl));
        memcpy(sc->last_sb_ctrl, buf, len);
        sc->last_sb_ctrl_len = len;
        sc->sb_ctrl_cnt++;
    }
    return 0;
}

static int sim_nb_send(void *ctx, int is_data, const uint8_t *buf, size_t len)
{
    struct sim_ctx *sc = ctx;
    if (!is_data) {
        assert(len <= sizeof(sc->last_nb_ctrl));
        memcpy(sc->last_nb_ctrl, buf, len);
        sc->last_nb_ctrl_len = len;
        sc->nb_ctrl_cnt++;
    }
    return 0;
}

static int sim_enc_ctrl(const uint8_t sid[4], const struct lwac_keys *keys,
                        uint8_t msg_type, uint8_t seq, const uint8_t *payload, size_t plen,
                        uint8_t *out)
{
    uint8_t blk[1024], aad[8];
    size_t blen = LWAC_FRAG_HDR_LEN + plen;
    assert(blen <= sizeof(blk));
    blk[0] = LWAPP_EL_CFG_FRAG;
    lw_put_be16(blk + 1, 8);
    lw_put_be16(blk + 3, LWAC_FRAG_CHUNK);
    lw_put_be16(blk + 5, (uint16_t)plen);
    blk[7] = 0; blk[8] = 1;
    lw_put_le16(blk + 9, 1);
    if (plen) memcpy(blk + LWAC_FRAG_HDR_LEN, payload, plen);
    out[0] = LWAPP_CTRL_FLAGS; out[1] = 0;
    lw_put_be16(out + 2, (uint16_t)(8 + blen + LWAC_CCM_TAG_LEN));
    out[4] = 0; out[5] = 0;
    out[6] = msg_type; out[7] = seq;
    lw_put_be16(out + 8, (uint16_t)(blen + LWAC_CCM_TAG_LEN));
    memcpy(out + 10, sid, 4);
    memcpy(aad, out + 6, 8);
    lw_put_be16(aad + 2, (uint16_t)blen);
    assert(lwac_aes_ccm_encrypt(keys->mic_key, keys->ccm_nonce, aad, 8, blk, blen, out + 14, LWAC_CCM_TAG_LEN) == 0);
    return (int)(14 + blen + LWAC_CCM_TAG_LEN);
}

static void sim_dec_ctrl(const struct lwac_keys *keys, const uint8_t *dg, size_t len,
                         uint8_t *msg_type, uint8_t *out, size_t *out_len)
{
    uint16_t elen = lw_be16(dg + 8);
    uint8_t aad[8], plain[1024];
    size_t plen = elen - LWAC_CCM_TAG_LEN;
    assert(len >= 14 + elen && elen >= LWAC_CCM_TAG_LEN);
    *msg_type = dg[6];
    memcpy(aad, dg + 6, 8);
    lw_put_be16(aad + 2, (uint16_t)plen);
    assert(lwac_aes_ccm_decrypt(keys->mic_key, keys->ccm_nonce, aad, 8, dg + 14, elen, plain, LWAC_CCM_TAG_LEN) == 0);
    assert(plain[0] == LWAPP_EL_CFG_FRAG);
    *out_len = lw_be16(plain + 5);
    memcpy(out, plain + LWAC_FRAG_HDR_LEN, *out_len);
}

/* The reference values of the controller's own tests (ZoneDirectorFtVectors.cs), which are hostap's */
static void test_ft_vectors(void)
{
    static const struct { const char *ssid, *mdid, *r0kh, *r1kh, *sta, *bss, *xx, *name, *kck, *kek, *tk; int sn, an; } v[] = {
        { "ft-vector-ssid", "a1b2", "020000000100", "020000000100", "020000000201", "020000000301",
          "d7720c5ce383a11d8c0f1698cccd3060b88e7870798c183c1aca1f4fc655efa9", "e408131c7719c8888f5989e49eba91fa",
          "b015658f26536f49a7112c2fab33fc8c", "e9c8a44eb5e6f4a857144b744d90ed78", "8f4b8e92b3f5853c45837e7ef22931db", 0x40, 0x60 },
        { "ft-sae-vector", "3c4d", "72306b682e766563746f722e6578616d706c65", "0200000001aa", "020000000202", "020000000311",
          "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf", "cdd2a260f584b942dceedf310fe1643c",
          "0fa61f6e393c11863f09b9f3b939ac97", "930a318ac43a7a6ffe1efd63168b9410", "032591b32c6750a8a6f5d22d213a53da", 0x11, 0x31 },
    };
    size_t i;
    for (i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        uint8_t mdid[2], r0kh[48], r1kh[6], sta[6], bss[6], xx[32], sn[32], an[32], kck[16], kek[16], tk[16], name[16], want[16];
        int j;
        for (j = 0; j < 32; j++) { sn[j] = (uint8_t)(v[i].sn + j); an[j] = (uint8_t)(v[i].an + j); }
        hex_to_bin(v[i].mdid, mdid, 2); hex_to_bin(v[i].r0kh, r0kh, 48); hex_to_bin(v[i].r1kh, r1kh, 6);
        hex_to_bin(v[i].sta, sta, 6); hex_to_bin(v[i].bss, bss, 6); hex_to_bin(v[i].xx, xx, 32);
        assert(lwac_ft_ptk(xx, (const uint8_t *)v[i].ssid, strlen(v[i].ssid), mdid, r0kh, strlen(v[i].r0kh) / 2, r1kh, bss, sta, an, sn, kck, kek, tk, name) == 0);
        hex_to_bin(v[i].name, want, 16); assert(memcmp(name, want, 16) == 0);
        hex_to_bin(v[i].kck, want, 16); assert(memcmp(kck, want, 16) == 0);
        hex_to_bin(v[i].kek, want, 16); assert(memcmp(kek, want, 16) == 0);
        hex_to_bin(v[i].tk, want, 16); assert(memcmp(tk, want, 16) == 0);
    }
    printf("PASS test_ft_vectors\n");
}

static const uint8_t t_bssid[6] = { 0xc8,0x08,0x73,0x15,0x81,0x18 }, t_sta[6] = { 0x4c,0x50,0xdd,0x01,0x02,0x03 };
static uint8_t t_rq[2048];
static size_t t_rq_len;
static int t_radius(void *ctx, const uint8_t *buf, size_t len) { (void)ctx; memcpy(t_rq, buf, len); t_rq_len = len; return 0; }

static void t_frame(struct lwac_app *app, uint8_t fc, const uint8_t *body, size_t len)
{
    uint8_t dg[512];
    memset(dg, 0, sizeof(dg));
    lw_put_be16(dg + 2, (uint16_t)(24 + len)); lw_put_be16(dg + 4, 0x2000);
    dg[6] = fc;
    memcpy(dg + 10, t_bssid, 6); memcpy(dg + 16, t_sta, 6); memcpy(dg + 22, t_bssid, 6);
    memcpy(dg + 30, body, len);
    lwac_sb_handle_data(app, dg, 30 + len);
}

static void t_assoc(struct lwac_app *app, const uint8_t *rsn, size_t len)
{
    uint8_t b[128] = { 0x31, 4, 10, 0, 1, 2, 0x82, 0x84 };
    if (len) memcpy(b + 8, rsn, len);
    t_frame(app, 0x00, b, 8 + len);
}

static void t_eapol(struct lwac_app *app, const uint8_t *e, size_t len)
{
    static const uint8_t snap[8] = { 0xaa,0xaa,0x03,0,0,0,0x88,0x8e };
    uint8_t b[256];
    memcpy(b, snap, 8); memcpy(b + 8, e, len);
    t_frame(app, 0x08, b, 8 + len);
}

/* The server's answer to the last request */
static void t_answer(struct lwac_app *app, uint8_t code, const uint8_t *eap, size_t len, const uint8_t *msk, int vlan)
{
    struct radius_msg *m = radius_msg_new(code, t_rq[1]);
    const uint8_t *sec = (const uint8_t *)app->auth.radius_secret;
    struct wpabuf *b;
    radius_msg_add_msg_auth(m);
    radius_msg_add_eap(m, eap, len);
    radius_msg_add_attr(m, RADIUS_ATTR_STATE, (const uint8_t *)"abcd", 4);
    if (msk) assert(radius_msg_add_mppe_keys(m, t_rq + 4, sec, strlen((const char *)sec), msk + 32, 32, msk, 32));
    if (vlan) {
        char v[8];
        radius_msg_add_attr_int32(m, RADIUS_ATTR_TUNNEL_TYPE, 13);
        radius_msg_add_attr_int32(m, RADIUS_ATTR_TUNNEL_MEDIUM_TYPE, 6);
        snprintf(v, sizeof(v), "%d", vlan);
        radius_msg_add_attr(m, RADIUS_ATTR_TUNNEL_PRIVATE_GROUP_ID, (uint8_t *)v, strlen(v));
    }
    assert(radius_msg_finish_srv(m, sec, strlen((const char *)sec), t_rq + 4) == 0);
    b = radius_msg_get_buf(m);
    lwac_eap_from_server(app, wpabuf_head(b), wpabuf_len(b));
    radius_msg_free(m);
}

static void test_admission(void)
{
    static struct lwac_app app;
    static struct sim_ctx sc;
    static const uint8_t rsn2[22] = { 48,20,1,0,0,0x0f,0xac,4,1,0,0,0x0f,0xac,4,1,0,0,0x0f,0xac,2,0,0 };
    static const uint8_t rsn1[22] = { 48,20,1,0,0,0x0f,0xac,4,1,0,0,0x0f,0xac,4,1,0,0,0x0f,0xac,1,0,0 };
    struct lwac_wlan_auth *w = &app.auth.wlans[0];
    uint8_t dec[1024], mtype, id, msk[64];
    size_t dlen;
    const uint8_t *f = sc.last_sb_data + 6;
    FILE *fp;
    int i;

    memset(&app, 0, sizeof(app));
    memset(&sc, 0, sizeof(sc));
    fp = fopen("/tmp/test_lwac_auth.conf", "w");
    fputs("sta_profile=zd1012\nblocked=02:00:00:00:00:09\nradius=127.0.0.2:18120:sekret\n\n"
          "[wlan]\nradio=0\nwlan_id=0\nbssid=c8:08:73:15:81:18\nssid_hex=6162\nakm=open\nvlan=1\napproved_only=1\napproved=02:00:00:00:00:01\n\n"
          "[wlan]\nradio=1\nwlan_id=1\nakm=open\nguest=1\nakms=6\n", fp);
    fclose(fp);
    assert(lwac_auth_load(&app.auth, "/tmp/test_lwac_auth.conf") == 0);
    remove("/tmp/test_lwac_auth.conf");
    assert(app.auth.blocked_count == 1 && app.auth.mac_count == 2 && app.auth.radius_port == 18120 && strcmp(app.auth.radius_secret, "sekret") == 0);
    assert(app.auth.wlans[1].guest && app.auth.wlans[1].akms == 6 && !app.auth.wlans[1].approved_only);
    assert(lwac_auth_admits(&app.auth, w, (const uint8_t *)"\x02\0\0\0\0\1") == 1);
    assert(lwac_auth_admits(&app.auth, w, t_sta) == 0 && lwac_auth_admits(&app.auth, &app.auth.wlans[1], t_sta) == 1);
    assert(lwac_auth_admits(&app.auth, &app.auth.wlans[1], (const uint8_t *)"\x02\0\0\0\0\x09") == 0);

    app.test_sb_send = sim_sb_send;
    app.test_nb_send = sim_nb_send;
    app.test_radius_send = t_radius;
    app.test_ctx = &sc;
    app.sb.state = LWAC_ST_RUN;
    app.sb.keyed = 1;
    memset(app.sb.keys.mic_key, 0x22, 16);
    app.sb.ap_ver[0] = 10; app.sb.ap_ver[1] = 1; app.sb.ap_ver[2] = 2;

    /* Not on the approved list: refused, with an answer */
    t_assoc(&app, NULL, 0);
    assert(sc.sb_ctrl_cnt == 0 && sc.sb_data_cnt == 1 && f[0] == 0x10 && lw_le16(f + 26) == 1);
    w->approved_only = 0;

    /* A guest of an open network: Add Mobile restricted, then the restriction itself */
    w->guest = 1;
    t_assoc(&app, NULL, 0);
    assert(sc.sb_ctrl_cnt == 2);
    sim_dec_ctrl(&app.sb.keys, sc.last_sb_ctrl, sc.last_sb_ctrl_len, &mtype, dec, &dlen);
    assert(mtype == LWAPP_MSG_MOB_REQ && dec[0] == LWAPP_EL_UPD_MOBILE && lw_be16(dec + 3 + 9) == 0x000d && lw_be32(dec + 3 + 0x0d) == 0);
    lwac_sta_clear(&app);
    w->guest = 0;

    /* A passphrase client at a WPA3 or enterprise network, and one without a security element */
    w->sec = LWAC_SEC_SAE; w->pmf = 2;
    sc.sb_data_cnt = 0;
    t_assoc(&app, rsn2, 22);
    assert(sc.sb_data_cnt == 1 && lw_le16(f + 26) == 43);
    t_assoc(&app, NULL, 0);
    assert(sc.sb_data_cnt == 2 && lw_le16(f + 26) == 40);

    /* 802.1X: identity, a challenge, then the server's key and VLAN start the handshake */
    w->sec = LWAC_SEC_DOT1X; w->pmf = 0; w->before_key_vlan = 4094;
    w->vgtk_count = 1; w->vgtk[0].vlan = 30;
    sc.sb_data_cnt = sc.sb_ctrl_cnt = 0;
    t_assoc(&app, rsn1, 22);
    assert(sc.sb_ctrl_cnt == 1 && sc.sb_data_cnt == 1 && f[33] == 0 && f[36] == 1 && f[40] == 1);
    id = f[37];
    {
        uint8_t r[12] = { 2, 0, 0, 8, 2, id, 0, 8, 1, 'b', 'o', 'b' };
        uint8_t ch[6] = { 1, 77, 0, 6, 25, 0x20 }, r2[10] = { 2, 0, 0, 6, 2, 77, 0, 6, 25, 0 }, ok[4] = { 3, 77, 0, 4 };
        t_eapol(&app, r, sizeof(r));
        assert(t_rq_len > 20 && t_rq[0] == RADIUS_CODE_ACCESS_REQUEST);
        t_answer(&app, RADIUS_CODE_ACCESS_CHALLENGE, ch, sizeof(ch), NULL, 0);
        assert(sc.sb_data_cnt == 2 && f[36] == 1 && f[37] == 77 && f[40] == 25);
        t_rq_len = 0;
        t_eapol(&app, r, sizeof(r)); /* the old answer again: not for the server */
        assert(t_rq_len == 0);
        t_eapol(&app, r2, sizeof(r2));
        assert(t_rq_len > 20);
        for (i = 0; i < 64; i++) msk[i] = (uint8_t)i;
        t_answer(&app, RADIUS_CODE_ACCESS_ACCEPT, ok, sizeof(ok), msk, 30);
    }
    assert(sc.sb_data_cnt == 4 && f[33] == 3); /* EAP-Success, then message 1 */
    assert(app.stas[0].state == LWAC_STA_M1_SENT && app.stas[0].vlan == 30 && !app.stas[0].eap && memcmp(app.stas[0].pmk, msk, 32) == 0);
    lwac_sta_clear(&app);

    /* The same with 802.11r: its keys start from the second half of the server's key */
    {
        uint8_t a[27], r[12] = { 2, 0, 0, 8, 2, 0, 0, 8, 1, 'b', 'o', 'b' }, ok[4] = { 3, 0, 0, 4 };
        static const uint8_t mde[5] = { 54, 3, 0x5a, 0x5a, 0 };
        memcpy(a, rsn1, 22); memcpy(a + 22, mde, 5);
        a[19] = 3;
        t_assoc(&app, a, 27);
        assert(app.stas[0].state == LWAC_STA_FREE && lw_le16(f + 26) == 54); /* no mobility domain here */
        w->has_mdid = 1; memcpy(w->mdid, mde + 2, 2);
        t_assoc(&app, a, 27);
        assert(app.stas[0].state == LWAC_STA_EAP);
        r[5] = f[37];
        t_eapol(&app, r, sizeof(r));
        t_answer(&app, RADIUS_CODE_ACCESS_ACCEPT, ok, sizeof(ok), msk, 30);
        assert(app.stas[0].state == LWAC_STA_M1_SENT && app.stas[0].akm == LWAC_AKM_FT_PSK && memcmp(app.stas[0].pmk, msk + 32, 32) == 0);
        w->has_mdid = 0;
        lwac_sta_clear(&app);
    }

    /* An account on a VLAN that no client of this network has */
    t_assoc(&app, rsn1, 22);
    {
        uint8_t r[12] = { 2, 0, 0, 8, 2, f[37], 0, 8, 1, 'b', 'o', 'b' }, ok[4] = { 3, 0, 0, 4 };
        t_eapol(&app, r, sizeof(r));
        t_answer(&app, RADIUS_CODE_ACCESS_ACCEPT, ok, sizeof(ok), msk, 31);
        assert(app.stas[0].state == LWAC_STA_FREE);
    }

    /* Frames for another network do not reach this one's session: no key, and no end */
    t_assoc(&app, rsn1, 22);
    {
        uint8_t r[12] = { 2, 0, 0, 8, 2, f[37], 0, 8, 1, 'b', 'o', 'b' };
        app.stas[0].bssid[5] ^= 1;
        t_rq_len = 0;
        t_eapol(&app, r, sizeof(r));
        assert(t_rq_len == 0 && app.stas[0].state == LWAC_STA_EAP);
        app.stas[0].bssid[5] ^= 1;
        t_eapol(&app, r, sizeof(r));
        assert(t_rq_len > 20);
    }
    lwac_sta_clear(&app);

    /* A WPA3 key kept for a client: gone once the password is another */
    for (i = 0; i < 2; i++) {
        fp = fopen("/tmp/test_lwac_auth.conf", "w");
        fputs("sta_profile=zd1012\n\n[wlan]\nradio=0\nwlan_id=0\nbssid=c8:08:73:15:81:18\nssid_hex=6162\nakm=sae\npmf=2\nvlan=1\npassphrase_hex=", fp);
        fputs(i ? "6c7761702d6c61622d32\n" : "6c7761702d6c61622d31\n", fp);
        fclose(fp);
        app.auth_path = "/tmp/test_lwac_auth.conf";
        if (i == 0) {
            lwac_sta_reload_auth(&app);
            app.stas[0].state = LWAC_STA_JOINED;
            memcpy(app.stas[0].bssid, w->bssid, 6);
            app.stas[0].have_sae_pmk = 1;
            assert(lwac_sta_reload_auth(&app) == 0 && app.stas[0].have_sae_pmk);
        } else
            assert(lwac_sta_reload_auth(&app) == 0 && !app.stas[0].have_sae_pmk);
    }
    remove("/tmp/test_lwac_auth.conf");
    memset(&app.stas[0], 0, sizeof(app.stas[0]));
    w->sec = LWAC_SEC_DOT1X; w->pmf = 0; w->akms = 0;

    /* A refused account */
    t_assoc(&app, rsn1, 22);
    {
        uint8_t r[12] = { 2, 0, 0, 8, 2, f[37], 0, 8, 1, 'b', 'o', 'b' }, no[4] = { 4, 1, 0, 4 };
        t_eapol(&app, r, sizeof(r));
        t_answer(&app, RADIUS_CODE_ACCESS_REJECT, no, sizeof(no), NULL, 0);
    }
    sim_dec_ctrl(&app.sb.keys, sc.last_sb_ctrl, sc.last_sb_ctrl_len, &mtype, dec, &dlen);
    assert(app.stas[0].state == LWAC_STA_FREE && dec[0] == LWAPP_EL_DEL_MOBILE);
    printf("PASS test_admission\n");
}

struct store_ctx { int n, live, state, end; uint32_t age[64]; uint8_t first[64]; struct lwac_keys *keys; uint8_t msg[8192]; size_t got; };

static int store_nb_send(void *ctx, int is_data, const uint8_t *buf, size_t len)
{
    struct store_ctx *c = ctx;
    uint8_t dec[2048], mtype;
    size_t dlen, p;
    if (is_data)
        return 0;
    sim_dec_ctrl(c->keys, buf, len, &mtype, dec, &dlen);
    if (mtype == LWAC_MSG_STORED && !dlen) c->end++;
    else if (mtype == LWAC_MSG_STORED) {
        assert(!c->end && !c->state && c->got + dlen <= sizeof(c->msg));
        memcpy(c->msg + c->got, dec, dlen);
        c->got += dlen;
        if (dlen == LWAC_FRAG_CHUNK && c->got < 4 * 908)
            return 0;
        for (p = 0; p < c->got; p += LWAC_STORED_HDR + 900) { /* every report of this test has 900 bytes */
            assert(c->msg[p] == LWAC_EL_STORED && lw_be16(c->msg + p + 1) == 5 && c->msg[p + 7] == LWAPP_MSG_WTP_EVT_REQ);
            c->age[c->n % 64] = lw_be32(c->msg + p + 3);
            c->first[c->n % 64] = c->msg[p + 8];
            c->n++;
        }
        assert(p == c->got);
        c->got = 0;
    } else if (mtype == LWAPP_MSG_CHG_ST_REQ) c->state++;
    else c->live++;
    return 0;
}

/* The controller away: the newest reports are kept, then sent with their age, before the Change State. */
static void test_store(void)
{
    static struct lwac_app app;
    static struct store_ctx c;
    uint8_t rep[900], scan[17];
    int i;
    memset(&app, 0, sizeof(app));
    memset(&c, 0, sizeof(c));
    memset(rep, 0, sizeof(rep));
    c.keys = &app.nb.keys;
    app.test_nb_send = store_nb_send;
    app.test_ctx = &c;
    app.nb.keyed = 1;
    app.store.size = 10 * 913 + 500; /* ten of them */

    /* Online: sent, and kept until an echo sent later is answered */
    app.nb.online = 1;
    lwac_store_report(&app, LWAPP_MSG_WTP_EVT_REQ, rep, sizeof(rep), 1000);
    assert(c.live == 1 && app.store.count == 1);
    lwac_store_confirmed(&app, 900);
    assert(app.store.count == 1);
    lwac_store_confirmed(&app, 1500);
    assert(app.store.count == 0);

    /* Away: 25 reports, the ring wraps, the last ten stay; a neighbour scan is not kept */
    app.nb.online = 0;
    memset(scan, 0, sizeof(scan));
    scan[0] = LWAPP_EL_VENDOR; lw_put_be16(scan + 1, 14); lw_put_be32(scan + 13, 0x06000005u);
    lwac_store_report(&app, LWAPP_MSG_REMOTE_IPC, scan, sizeof(scan), 1500);
    assert(app.store.count == 0);
    for (i = 0; i < 25; i++) {
        rep[0] = (uint8_t)i;
        lwac_store_report(&app, LWAPP_MSG_WTP_EVT_REQ, rep, sizeof(rep), 2000 + i * 1000);
    }
    assert(app.store.count == 10 && c.live == 1);

    /* Back: a new report waits for its turn, the Change State for all of them */
    app.nb.online = 1;
    app.sb.chg_st_req_len = 4;
    lwac_store_begin(&app);
    lwac_store_change_state(&app);
    rep[0] = 99;
    lwac_store_report(&app, LWAPP_MSG_WTP_EVT_REQ, rep, sizeof(rep), 30000);
    assert(c.live == 1 && c.state == 0);
    lwac_store_tick(&app, 31000);
    assert(c.n == 10 && c.first[0] == 16 && c.age[0] == 13000 && c.first[8] == 24 && c.first[9] == 99 && c.age[9] == 1000);
    assert(c.end == 1 && c.state == 1 && !app.store.buf && !app.store.sending);
    lwac_store_tick(&app, 32000);
    assert(c.n == 10 && c.end == 1);

    /* Gone again half way: the rest is kept for the next time */
    app.store.size = 100 * 913;
    app.nb.online = 0;
    for (i = 0; i < 80; i++) {
        rep[0] = (uint8_t)i;
        lwac_store_report(&app, LWAPP_MSG_WTP_EVT_REQ, rep, sizeof(rep), 40000 + i);
    }
    memset(&c, 0, sizeof(c));
    c.keys = &app.nb.keys;
    app.nb.online = 1;
    lwac_store_begin(&app);
    lwac_store_tick(&app, 50000);
    lwac_store_tick(&app, 50100); /* too soon */
    i = c.n;
    assert(i == 40 && !c.end);
    app.nb.online = 0;
    lwac_store_tick(&app, 51000);
    assert(c.n == i);
    app.nb.online = 1;
    lwac_store_begin(&app);
    lwac_store_tick(&app, 52000);
    assert(c.n == 80 && c.end == 1);
    printf("PASS test_store\n");
}

static void test_replay(void)
{
    static struct lwac_app app;
    static struct sim_ctx sc;
    static const uint8_t rc0[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, 0 };
    uint8_t file[3 + 7 + 3 + 62 + 3 + 7], pkt[256], dec[1024], mtype, *m = file;
    size_t dlen;
    int plen;
    FILE *fp;
    memset(&app, 0, sizeof(app));
    memset(&sc, 0, sizeof(sc));
    memset(file, 0, sizeof(file));
    m[0] = LWAPP_MSG_CFG_UPD_REQ; lw_put_be16(m + 1, 7); memcpy(m + 3, rc0, 7); m += 10;
    m[0] = LWAPP_MSG_WLAN_REQ; lw_put_be16(m + 1, 62);
    m[3] = LWAPP_EL_ADD_WLAN; lw_put_be16(m + 4, 59); m[6] = 1; lw_put_be16(m + 9, 5); m += 65;
    m[0] = LWAPP_MSG_CFG_UPD_REQ; lw_put_be16(m + 1, 7); memcpy(m + 3, rc0, 7);
    fp = fopen("/tmp/test_lwac.replay", "wb");
    fwrite(file, 1, sizeof(file), fp);
    fclose(fp);
    app.replay_path = "/tmp/test_lwac.replay";
    app.test_sb_send = sim_sb_send;
    app.test_nb_send = sim_nb_send;
    app.test_ctx = &sc;
    app.sb.keyed = 1;
    app.cache.valid = 1;
    app.cache.cfg_resp_len = 7;
    memcpy(app.cache.cfg_resp, rc0, 7);
    lwac_sb_replay_offline_config(&app);
    /* The Configure Response and the first message; each next one only after the answer */
    assert(sc.sb_ctrl_cnt == 2 && app.replay);
    lwac_replay_tick(&app, lwac_mono_ms() + 1000);
    assert(sc.sb_ctrl_cnt == 2);
    lwac_replay_tick(&app, lwac_mono_ms() + 16000); /* no answer: the same again */
    assert(sc.sb_ctrl_cnt == 3);
    plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_CFG_UPD_RSP, app.replay_seq, rc0, 7, pkt);
    lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
    sim_dec_ctrl(&app.sb.keys, sc.last_sb_ctrl, sc.last_sb_ctrl_len, &mtype, dec, &dlen);
    assert(sc.sb_ctrl_cnt == 4 && mtype == LWAPP_MSG_WLAN_REQ && dlen == 62 && !app.sb.applied_wlan_valid[0]);
    plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_WLAN_RSP, app.replay_seq, rc0, 7, pkt);
    lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(sc.sb_ctrl_cnt == 5 && app.sb.applied_wlan_valid[0] && app.sb.applied_wlan_radio[0] == 1 && app.sb.applied_wlan_id[0] == 5);
    plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_CFG_UPD_RSP, app.replay_seq, rc0, 7, pkt);
    lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(sc.sb_ctrl_cnt == 5 && !app.replay && app.script_runs == 3 && sc.nb_ctrl_cnt == 0);

    /* The commands that follow */
    fp = fopen("/tmp/test_lwac.sh", "w");
    fputs("echo x > /tmp/test_lwac.ran\n", fp);
    fclose(fp);
    remove("/tmp/test_lwac.ran");
    app.script_path = "/tmp/test_lwac.sh";
    lwac_replay_tick(&app, app.script_at_ms);
    assert(app.script_runs == 2 && app.script_pid > 0);
    waitpid(app.script_pid, NULL, 0);
    assert(access("/tmp/test_lwac.ran", F_OK) == 0);
    remove("/tmp/test_lwac.ran"); remove("/tmp/test_lwac.sh"); remove("/tmp/test_lwac.replay");
    printf("PASS test_replay\n");
}

static void test_e2e_proxy_and_offline(void)
{
    static struct lwac_app app;
    static struct sim_ctx sc;
    uint8_t cfg_el[32], add_wlan[3 + 51 + 8], upd_wlan[3 + 43];
    uint8_t pkt[1024], dec[1024], mtype;
    size_t dlen;
    int plen, prev_sb;
    const uint8_t gtk_orig[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    const uint8_t gtk_new[16]  = { 0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf,0xb0 };
    const uint8_t bssid[6] = { 0xc8,0x08,0x73,0x15,0x81,0x18 };
    const uint8_t sta_mac[6] = { 0x4c,0x50,0xdd,0x01,0x02,0x03 };

    memset(&app, 0, sizeof(app));
    memset(&sc, 0, sizeof(sc));
    app.cache_path = "/tmp/test_lwac_e2e.cache";
    app.test_sb_send = sim_sb_send;
    app.test_nb_send = sim_nb_send;
    app.test_ctx = &sc;
    app.sb.state = LWAC_ST_RUN;
    app.sb.keyed = 1;
    memset(app.sb.sid, 0x11, 4);
    memset(app.sb.keys.mic_key, 0x22, 16);
    memset(app.sb.keys.ccm_nonce, 0x33, 13);
    app.sb.ap_ver[0] = 10; app.sb.ap_ver[1] = 1; app.sb.ap_ver[2] = 2;

    app.nb.enabled = 1;
    app.nb.online = 1;
    app.nb.keyed = 1;
    app.nb.state = LWAC_ST_RUN;
    memset(app.nb.sid, 0x44, 4);
    memset(app.nb.keys.mic_key, 0x55, 16);
    memset(app.nb.keys.ccm_nonce, 0x66, 13);

    /* Configure WLAN 0 on radio 0 in auth DB */
    app.auth.has_profile = 1;
    app.auth.profile = LWAC_PROF_ZD1012;
    app.auth.wlans[0].used = 1;
    app.auth.wlans[0].radio = 0;
    app.auth.wlans[0].wlan_id = 0;
    memcpy(app.auth.wlans[0].bssid, bssid, 6);
    strcpy(app.auth.wlans[0].ssid, "rmc-wpa2");
    app.auth.wlans[0].ssid_len = 8;
    app.auth.wlans[0].sec = LWAC_SEC_PSK;
    app.auth.wlans[0].vlan = 1;
    assert(lwac_wpa_pmk("testpass123", (const uint8_t *)"rmc-wpa2", 8, app.auth.wlans[0].pmk) == 0);
    app.auth.wlans[0].has_pmk = 1;
    {
        static const uint8_t rsn[22] = { 48,20,1,0,0,0x0f,0xac,4,1,0,0,0x0f,0xac,4,1,0,0,0x0f,0xac,2,0,0 };
        memcpy(app.auth.wlans[0].rsn, rsn, sizeof(rsn));
        app.auth.wlans[0].rsn_len = sizeof(rsn);
    }

    /* 1. Upstream sends 0x0b Configure Response with Vendor(104)/SysInfo(0x000a) -> cached & applied hash recorded */
    cfg_el[0] = LWAPP_EL_RESULT; lw_put_be16(cfg_el + 1, 4);
    cfg_el[3] = 0; cfg_el[4] = 0; cfg_el[5] = 0; cfg_el[6] = 0;
    cfg_el[7] = LWAPP_EL_VENDOR; lw_put_be16(cfg_el + 8, 4 + 4 + 12);
    cfg_el[10] = 0x00; cfg_el[11] = 0x16; cfg_el[12] = 0x81; cfg_el[13] = 0x68;
    lw_put_be16(cfg_el + 14, 0x000a);
    lw_put_be16(cfg_el + 16, 12);
    memset(cfg_el + 18, 0, 12);
    lw_put_be32(cfg_el + 14 + 0x0c, 1700000001u); /* SysInfo.Time #1 */
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_CFG_RESP, 1, cfg_el, 30, pkt);
    app.pending_cfg_resp = 1;
    app.pending_cfg_seq = 9;
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(app.cache.valid == 1 && app.sb.applied_cfg_valid == 1 && app.pending_cfg_resp == 0);

    /* Capture southbound 0x10 Change State Request for zero-drop reconnect replay */
    {
        static const uint8_t chg_el[5] = { LWAPP_EL_RESULT, 0, 2, 0, 0 };
        plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_CHG_ST_REQ, 10, chg_el, sizeof(chg_el), pkt);
        lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
        assert(app.sb.chg_st_req_len == sizeof(chg_el));
    }

    /* 2. Upstream sends 0x25 Add WLAN (radio=0, wid=0, CCMP GTK orig) -> forwarded, cached, synced */
    memset(add_wlan, 0, sizeof(add_wlan));
    add_wlan[0] = LWAPP_EL_ADD_WLAN;
    lw_put_be16(add_wlan + 1, 51 + 8);
    add_wlan[3 + 0] = 0;                 /* radio 0 */
    lw_put_be16(add_wlan + 3 + 1, 0x0431);
    lw_put_be16(add_wlan + 3 + 3, 0);    /* wlan_id 0 */
    lw_put_be32(add_wlan + 3 + 5, 4);    /* CCMP */
    memcpy(add_wlan + 3 + 9, gtk_orig, 16);
    add_wlan[3 + 41] = 1;                /* gtk_id 1 */
    memcpy(add_wlan + 3 + 51, "rmc-wpa2", 8);
    prev_sb = sc.sb_ctrl_cnt;
    sc.nb_ctrl_cnt = 0;
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_WLAN_REQ, 2, add_wlan, sizeof(add_wlan), pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(sc.sb_ctrl_cnt == prev_sb + 1);
    assert(app.auth.wlans[0].has_gtk == 1 && app.auth.wlans[0].gtk_id == 1);
    assert(memcmp(app.auth.wlans[0].gtk, gtk_orig, 16) == 0);

    /* Bug B regression: unacked retransmit of seq=2 MUST be forwarded, NOT falsely acked upstream */
    prev_sb = sc.sb_ctrl_cnt;
    sc.nb_ctrl_cnt = 0;
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(sc.sb_ctrl_cnt == prev_sb + 1);
    assert(sc.nb_ctrl_cnt == 0);

    /* Now apmgr confirms seq=2 with 0x26 Result=0 -> forwarded upstream AND commits applied_wlan */
    {
        static const uint8_t rc0_el[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, 0 };
        plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_WLAN_RSP, 2, rc0_el, sizeof(rc0_el), pkt);
        sc.nb_ctrl_cnt = 0;
        lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
        assert(sc.nb_ctrl_cnt == 1 && app.sb.pend_wlan_valid == 0);
        sim_dec_ctrl(&app.nb.keys, sc.last_nb_ctrl, sc.last_nb_ctrl_len, &mtype, dec, &dlen);
        assert(mtype == LWAPP_MSG_WLAN_RSP && sc.last_nb_ctrl[7] == 2);
    }

    /* 3. Upstream sends 0x25 Update WLAN (rotated GTK) -> synced to auth DB and cache */
    memset(upd_wlan, 0, sizeof(upd_wlan));
    upd_wlan[0] = LWAPP_EL_UPD_WLAN;
    lw_put_be16(upd_wlan + 1, 43);
    upd_wlan[3 + 0] = 0;
    lw_put_be16(upd_wlan + 3 + 1, 0);
    lw_put_be32(upd_wlan + 3 + 3, 4);
    memcpy(upd_wlan + 3 + 7, gtk_new, 16);
    upd_wlan[3 + 39] = 2;
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_WLAN_REQ, 3, upd_wlan, sizeof(upd_wlan), pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(app.auth.wlans[0].gtk_id == 2 && memcmp(app.auth.wlans[0].gtk, gtk_new, 16) == 0);
    assert(app.cache.wlans[0].gtk_id == 2 && memcmp(app.cache.wlans[0].gtk, gtk_new, 16) == 0);

    /* 4. Identical Add WLAN on reconnect -> suppressed, synthetic 0x26 Result=0 sent upstream */
    prev_sb = sc.sb_ctrl_cnt;
    sc.nb_ctrl_cnt = 0;
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_WLAN_REQ, 7, add_wlan, sizeof(add_wlan), pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(sc.sb_ctrl_cnt == prev_sb);
    assert(sc.nb_ctrl_cnt == 1);
    sim_dec_ctrl(&app.nb.keys, sc.last_nb_ctrl, sc.last_nb_ctrl_len, &mtype, dec, &dlen);
    assert(mtype == LWAPP_MSG_WLAN_RSP && sc.last_nb_ctrl[7] == 7 && dlen == 7 && lw_be32(dec + 3) == 0);

    /* 5. Reconnect 0x0b with different SysInfo.Time -> zero-drop (no southbound push) + 0x10 replayed upstream */
    prev_sb = sc.sb_ctrl_cnt;
    sc.nb_ctrl_cnt = 0;
    lw_put_be32(cfg_el + 14 + 0x0c, 1700009999u); /* SysInfo.Time #2 */
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_CFG_RESP, 8, cfg_el, 30, pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(sc.sb_ctrl_cnt == prev_sb);
    assert(sc.nb_ctrl_cnt == 1);
    sim_dec_ctrl(&app.nb.keys, sc.last_nb_ctrl, sc.last_nb_ctrl_len, &mtype, dec, &dlen);
    assert(mtype == LWAPP_MSG_CHG_ST_REQ);

    /* Bug A regression: background Discovery Request (0x01) in RUN MUST NOT wipe sb->keyed / sb->sid */
    {
        uint8_t disc[32];
        uint8_t orig_sid[4];
        memcpy(orig_sid, app.sb.sid, 4);
        memset(disc, 0, sizeof(disc));
        disc[0] = LWAPP_CTRL_FLAGS;
        lw_put_be16(disc + 2, 16);
        disc[6] = LWAPP_MSG_DISC_REQ;
        disc[7] = 22;
        lw_put_be16(disc + 8, 8);
        disc[10] = 0xde; disc[11] = 0xad; disc[12] = 0xbe; disc[13] = 0xef;
        disc[14] = LWAPP_EL_WTP_DESC; lw_put_be16(disc + 15, 5);
        sc.sb_ctrl_cnt = 0;
        lwac_sb_handle_ctrl(&app, disc, 22);
        assert(sc.sb_ctrl_cnt == 1);
        assert(sc.last_sb_ctrl[6] == LWAPP_MSG_DISC_RESP);
        assert(lw_be32(sc.last_sb_ctrl + 10) == 0xdeadbeefu);
        assert(app.sb.keyed == 1 && app.sb.state == LWAC_ST_RUN);
        assert(memcmp(app.sb.sid, orig_sid, 4) == 0);

        /* Verify encrypted ECHO_REQ under original session still gets answered */
        plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_ECHO_REQ, 23, NULL, 0, pkt);
        sc.sb_ctrl_cnt = 0;
        lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
        assert(sc.sb_ctrl_cnt == 1);
        sim_dec_ctrl(&app.sb.keys, sc.last_sb_ctrl, sc.last_sb_ctrl_len, &mtype, dec, &dlen);
        assert(mtype == LWAPP_MSG_ECHO_RSP && sc.last_sb_ctrl[7] == 23);
    }

    /* 6. Cut upstream -> offline WPA2-PSK client Assoc + 4-way handshake (M1->M2->M3->M4) */
    app.nb.online = 0;
    {
        uint8_t dg[256], snonce[32], kck[16], kek[16], tk[16], m2[160], m4[128], mic[16];
        uint8_t *m1_eapol, *m3_eapol;
        size_t flen, m2_len, m4_len;
        memset(snonce, 0x77, 32);

        /* Assoc Request */
        flen = 24 + 4 + 22;
        memset(dg, 0, 6 + flen);
        dg[0] = 0; lw_put_be16(dg + 2, (uint16_t)flen); lw_put_be16(dg + 4, 0x2000);
        dg[6] = 0x00; /* Assoc Req */
        memcpy(dg + 6 + 4, bssid, 6);
        memcpy(dg + 6 + 10, sta_mac, 6);
        memcpy(dg + 6 + 16, bssid, 6);
        memcpy(dg + 6 + 24 + 4, app.auth.wlans[0].rsn, 22);
        sc.sb_data_cnt = 0;
        lwac_sb_handle_data(&app, dg, 6 + flen);
        assert(sc.sb_data_cnt == 1); /* M1 sent */
        m1_eapol = sc.last_sb_data + 6 + 24 + 8;

        /* Verify M1 -> build M2 */
        lwac_wpa_ptk(LWAC_AKM_PSK, app.auth.wlans[0].pmk, bssid, sta_mac, m1_eapol + 17, snonce, kck, kek, tk);
        m2_len = 99 + 22;
        memset(m2, 0, m2_len);
        m2[0] = 1; m2[1] = 3; lw_put_be16(m2 + 2, (uint16_t)(m2_len - 4)); m2[4] = 2;
        lw_put_be16(m2 + 5, 0x010a); lw_put_be16(m2 + 7, 16);
        memcpy(m2 + 9, m1_eapol + 9, 8);
        memcpy(m2 + 17, snonce, 32);
        lw_put_be16(m2 + 97, 22);
        memcpy(m2 + 99, app.auth.wlans[0].rsn, 22);
        assert(lwac_wpa_eapol_mic(LWAC_AKM_PSK, kck, m2, m2_len, mic) == 0);
        memcpy(m2 + 81, mic, 16);

        flen = 24 + 8 + m2_len;
        memset(dg, 0, 6 + flen);
        dg[0] = 0; lw_put_be16(dg + 2, (uint16_t)flen); lw_put_be16(dg + 4, 0x2000);
        dg[6] = 0x08;
        memcpy(dg + 6 + 4, bssid, 6);
        memcpy(dg + 6 + 10, sta_mac, 6);
        memcpy(dg + 6 + 16, bssid, 6);
        {
            static const uint8_t snap[8] = { 0xaa,0xaa,0x03,0,0,0,0x88,0x8e };
            memcpy(dg + 6 + 24, snap, 8);
            memcpy(dg + 6 + 32, m2, m2_len);
        }
        sc.sb_data_cnt = 0;
        lwac_sb_handle_data(&app, dg, 6 + flen);
        assert(sc.sb_data_cnt == 1); /* M3 sent */
        m3_eapol = sc.last_sb_data + 6 + 24 + 8;

        /* Verify M3 -> build M4 */
        m4_len = 99;
        memset(m4, 0, m4_len);
        m4[0] = 1; m4[1] = 3; lw_put_be16(m4 + 2, (uint16_t)(m4_len - 4)); m4[4] = 2;
        lw_put_be16(m4 + 5, 0x030a); lw_put_be16(m4 + 7, 16);
        memcpy(m4 + 9, m3_eapol + 9, 8);
        assert(lwac_wpa_eapol_mic(LWAC_AKM_PSK, kck, m4, m4_len, mic) == 0);
        memcpy(m4 + 81, mic, 16);

        flen = 24 + 8 + m4_len;
        lw_put_be16(dg + 2, (uint16_t)flen);
        memcpy(dg + 6 + 32, m4, m4_len);
        prev_sb = sc.sb_ctrl_cnt;
        lwac_sb_handle_data(&app, dg, 6 + flen);
        assert(sc.sb_ctrl_cnt == prev_sb + 1); /* 0x27 Update Mobile Param sent */
        sim_dec_ctrl(&app.sb.keys, sc.last_sb_ctrl, sc.last_sb_ctrl_len, &mtype, dec, &dlen);
        assert(mtype == LWAPP_MSG_MOB_REQ && dec[0] == LWAPP_EL_UPD_MOBILE && lw_be16(dec + 1) == 321);
        assert(app.stas[0].state == LWAC_STA_JOINED);
    }

    /* 7. The AP restarts while the controller is away: it repeats its Configure Request every 4 s, which must not put the wait off */
    {
        static const uint8_t req[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, 0 };
        uint8_t vk[3 + 113], add[3 + 9], del[3 + 7];
        int64_t first;
        const uint8_t online_mac[6] = { 0x02, 0, 0, 0, 0, 0x77 };

        memset(vk, 0x5a, sizeof(vk));
        vk[0] = LWAPP_EL_VENDOR; lw_put_be16(vk + 1, 113);
        vk[3] = 0; vk[4] = 0x16; vk[5] = 0x81; vk[6] = 0x68;
        lw_put_be16(vk + 7, 0x0017); vk[9] = 0; lw_put_be16(vk + 10, 0);
        assert(lwac_cache_note_vlan_keys(&app.cache, LWAPP_MSG_CFG_UPD_REQ, vk, sizeof(vk)) == 1);
        assert(lwac_cache_note_vlan_keys(&app.cache, LWAPP_MSG_CFG_UPD_REQ, vk, sizeof(vk)) == 0);
        assert(lwac_cache_save(&app.cache, app.cache_path) == 0);
        assert(lwac_cache_load(&app.cache, app.cache_path) == 0);
        assert(app.cache.vkeys[0].used && app.cache.vkeys[0].len == sizeof(vk) && memcmp(app.cache.vkeys[0].data, vk, sizeof(vk)) == 0);

        app.nb.state = LWAC_ST_IDLE; app.nb.keyed = 0;
        app.sb.disc_req_len = 0; /* no attempts upstream in this test */
        app.sb.state = LWAC_ST_CONFIG;
        app.pending_cfg_resp = 0;
        app.offline_grace_ms = 5000;
        plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_CFG_REQ, 40, req, sizeof(req), pkt);
        lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
        assert(app.pending_cfg_resp == 1);
        first = app.sb_cfg_req_at_ms -= 4300;
        plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_CFG_REQ, 41, req, sizeof(req), pkt);
        lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
        assert(app.sb_cfg_req_at_ms == first && app.pending_cfg_seq == 41);
        sc.sb_ctrl_cnt = 0;
        lwac_nb_tick(&app, first + 5001);
        assert(app.sb.state == LWAC_ST_RUN && app.pending_cfg_resp == 0);
        sim_dec_ctrl(&app.sb.keys, sc.last_sb_ctrl, sc.last_sb_ctrl_len, &mtype, dec, &dlen);
        assert(mtype == LWAPP_MSG_CFG_UPD_REQ && dlen == sizeof(vk) && memcmp(dec, vk, dlen) == 0);

        /* 8. A client the controller let in keeps its association id: no client gets it offline until it is gone */
        memset(add, 0, sizeof(add));
        add[0] = LWAPP_EL_ADD_MOBILE; lw_put_be16(add + 1, 9);
        lw_put_be16(add + 4, 7); memcpy(add + 6, online_mac, 6);
        lwac_sta_note_mobile(&app, add, sizeof(add));
        assert(memcmp(app.aids[7].mac, online_mac, 6) == 0);
        memset(del, 0, sizeof(del));
        del[0] = LWAPP_EL_DEL_MOBILE; lw_put_be16(del + 1, 7); memcpy(del + 4, online_mac, 6);
        lwac_sta_note_mobile(&app, del, sizeof(del));
        assert(app.aids[7].mac[5] == 0);
    }

    remove(app.cache_path);
    printf("PASS test_e2e_proxy_and_offline\n");
}

int main(void)
{
    test_lwapp_join();
    test_lwapp_ccm();
    test_sae_vectors();
    test_framing_and_cache();
    test_ft_vectors();
    test_admission();
    test_replay();
    test_store();
    test_e2e_proxy_and_offline();
    printf("ALL LWAC UNIT TESTS PASSED\n");
    return 0;
}
