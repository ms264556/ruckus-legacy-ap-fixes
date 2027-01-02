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
#include "crypto/aes_wrap.h"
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

        /* Its time: the later of the AP's and the stored one, which is renewed when it is more than a day off */
        {
            static struct lwac_cache t;
            t.profile = LWAC_PROF_ZD1051;
            lw_put_be32(blk + 7 + 0x0c, 1800000000u);
            assert(lwac_cache_set_cfg_resp(&t, blk, sizeof(blk)) == 1);
            lwac_set_sysinfo_time(blk, sizeof(blk), t.profile, 1000);
            assert(lw_be32(blk + 7 + 0x0c) == 1800000000u);
            lwac_set_sysinfo_time(blk, sizeof(blk), t.profile, 1800086400u);
            assert(lw_be32(blk + 7 + 0x0c) == 1800086400u);
            assert(lwac_cache_set_cfg_resp(&t, blk, sizeof(blk)) == 0 && lw_be32(t.cfg_resp + 7 + 0x0c) == 1800000000u);
            lw_put_be32(blk + 7 + 0x0c, 1800086401u);
            assert(lwac_cache_set_cfg_resp(&t, blk, sizeof(blk)) == 2 && lw_be32(t.cfg_resp + 7 + 0x0c) == 1800086401u);
        }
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
    int nb_data_cnt;
    uint8_t nb_types[8];           /* of the first ones counted */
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
    if (is_data) {
        sc->nb_data_cnt++;
    } else {
        assert(len <= sizeof(sc->last_nb_ctrl));
        memcpy(sc->last_nb_ctrl, buf, len);
        sc->last_nb_ctrl_len = len;
        if (sc->nb_ctrl_cnt < 8)
            sc->nb_types[sc->nb_ctrl_cnt] = buf[6];
        sc->nb_ctrl_cnt++;
    }
    return 0;
}

static int sim_enc_ctrl(const uint8_t sid[4], const struct lwac_keys *keys,
                        uint8_t msg_type, uint8_t seq, const uint8_t *payload, size_t plen,
                        uint8_t *out)
{
    uint8_t blk[3600], aad[8];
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
    /* To the AP, a Mobile Configure Request goes to the kernel: its status, and no fragment header */
    if (*msg_type == LWAPP_MSG_MOB_REQ) {
        assert(lw_be16(dg + 4) == LWAPP_STATUS_DRIVER && plain[0] != LWAPP_EL_CFG_FRAG);
        *out_len = plen;
        memcpy(out, plain, plen);
        return;
    }
    assert(lw_be16(dg + 4) == 0 && plain[0] == LWAPP_EL_CFG_FRAG);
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

static struct lwac_vlan_gtk t_vg[2];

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
    w->vgtk = t_vg; w->vgtk_count = 1; w->vgtk[0].vlan = 30;
    sc.sb_data_cnt = sc.sb_ctrl_cnt = 0;
    t_assoc(&app, rsn1, 22);
    assert(sc.sb_ctrl_cnt == 1 && sc.sb_data_cnt == 1 && f[33] == 0 && f[36] == 1 && f[40] == 1);
    id = f[37];
    {
        uint8_t r[12] = { 2, 0, 0, 8, 2, id, 0, 8, 1, 'b', 'o', 'b' };
        uint8_t other = id ^ 1, ch[6] = { 1, other, 0, 6, 25, 0x20 }, r2[10] = { 2, 0, 0, 6, 2, other, 0, 6, 25, 0 }, ok[4] = { 3, other, 0, 4 };
        t_eapol(&app, r, sizeof(r));
        assert(t_rq_len > 20 && t_rq[0] == RADIUS_CODE_ACCESS_REQUEST);
        t_answer(&app, RADIUS_CODE_ACCESS_CHALLENGE, ch, sizeof(ch), NULL, 0);
        assert(sc.sb_data_cnt == 2 && f[36] == 1 && f[37] == other && f[40] == 25);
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

    /* The server refuses the password: the client is sent away and the controller hears of it. No answer at all is no refusal */
    for (i = 0; i < 2; i++) {
        uint8_t r[12] = { 2, 0, 0, 8, 2, 0, 0, 8, 1, 'b', 'o', 'b' }, no[4] = { 4, 0, 0, 4 };
        t_assoc(&app, rsn1, 22);
        r[5] = f[37];
        t_eapol(&app, r, sizeof(r));
        app.store.count = app.store.used = app.store.head = 0;
        memset(app.refused, 0, sizeof(app.refused));
        if (i == 0) t_answer(&app, RADIUS_CODE_ACCESS_REJECT, no, sizeof(no), NULL, 0);
        else for (id = 0; id < 20 && app.stas[0].state != LWAC_STA_FREE; id++) lwac_sta_tick(&app, lwac_mono_ms() + 60000 * (id + 1));
        assert(app.stas[0].state == LWAC_STA_FREE && app.store.count == (i == 0));
        if (i == 0) assert(app.store.buf[(app.store.head + 12) % app.store.size] == 0xf1 && app.store.buf[(app.store.head + 13 + 16) % app.store.size] == LWAC_REFUSED_PASSWORD);
        lwac_sta_clear(&app);
    }
    app.store.count = app.store.used = app.store.head = 0;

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

/* The controller's answers to a join of this program, up to its Join Confirm; ver: what it names in the WTP Descriptor */
static void sim_nb_join(struct lwac_app *app, const uint8_t ver[8])
{
    uint8_t pkt[256], rk0[32], anonce[16], desc[16];
    size_t pos = LWAC_CTRL_HDR_LEN, len = 0;
    app->nb.online = app->nb.keyed = 0;
    app->nb.state = LWAC_ST_JOIN;
    memset(app->nb.auto_psk, 0x5a, 32);
    memset(anonce, 0x77, 16);
    memset(desc, 0, 16);
    memcpy(desc + 4, ver, 8);
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = LWAPP_CTRL_FLAGS;
    pkt[6] = LWAPP_MSG_JOIN_RESP;
    memcpy(pkt + 10, app->nb.sid, 4);
    pkt[pos] = LWAPP_EL_ANONCE; lw_put_be16(pkt + pos + 1, 16); memcpy(pkt + pos + 3, anonce, 16); pos += 19;
    pkt[pos] = LWAPP_EL_WTP_DESC; lw_put_be16(pkt + pos + 1, 16); memcpy(pkt + pos + 3, desc, 16); pos += 19;
    lwac_compute_rk0(app->nb.auto_psk, 32, app->nb.sid, app->nb.ap_mac, app->nb.ac_mac, rk0);
    assert(lwac_append_psk_mic(pkt, pos, sizeof(pkt), rk0 + 16, &len) == 0);
    lwac_nb_handle_ctrl(app, pkt, len);
    assert(app->nb.state == LWAC_ST_JOIN_CFM);
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = LWAPP_CTRL_FLAGS;
    pkt[6] = LWAPP_MSG_JOIN_CFM;
    memcpy(pkt + 10, app->nb.sid, 4);
    assert(lwac_append_psk_mic(pkt, LWAC_CTRL_HDR_LEN, sizeof(pkt), app->nb.keys.mic_key, &len) == 0);
    lwac_nb_handle_ctrl(app, pkt, len);
    assert(app->nb.keyed);
}

/* What the AP reads in the answer to its Discovery Request */
static const uint8_t *sim_told(struct lwac_app *app, struct sim_ctx *sc)
{
    uint8_t d[40];
    size_t p = LWAC_CTRL_HDR_LEN;
    memset(d, 0, sizeof(d));
    d[0] = LWAPP_CTRL_FLAGS;
    d[6] = LWAPP_MSG_DISC_REQ;
    lw_put_be16(d + 8, 19);
    d[14] = LWAPP_EL_WTP_DESC; lw_put_be16(d + 15, 16);
    memcpy(d + 21, app->sb.ap_ver, 8);
    sc->sb_ctrl_cnt = 0;
    lwac_sb_handle_ctrl(app, d, 33);
    assert(sc->sb_ctrl_cnt == 1 && sc->last_sb_ctrl[6] == LWAPP_MSG_DISC_RESP);
    while (sc->last_sb_ctrl[p] != LWAPP_EL_WTP_DESC)
        p += 3 + lw_be16(sc->last_sb_ctrl + p + 1);
    return sc->last_sb_ctrl + p + 7;
}

static size_t t_radio_update(uint8_t *m, uint8_t state)
{
    static const uint8_t rc0[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, 0 };
    m[0] = LWAPP_MSG_CFG_UPD_REQ; lw_put_be16(m + 1, 12); memcpy(m + 3, rc0, 7);
    m[10] = LWAPP_EL_ADMIN_STATE; lw_put_be16(m + 11, 2); m[13] = 0; m[14] = state;
    return 15;
}

static size_t t_add_wlan(uint8_t *m, uint16_t id)
{
    memset(m, 0, 65);
    m[0] = LWAPP_MSG_WLAN_REQ; lw_put_be16(m + 1, 62);
    m[3] = LWAPP_EL_ADD_WLAN; lw_put_be16(m + 4, 59); m[6] = 0; lw_put_be16(m + 9, id);
    return 65;
}

/* The controller stops: seconds later clients are served here, and an AP that had not all its networks gets the rest */
static void test_controller_stops(void)
{
    static struct lwac_app app;
    static struct sim_ctx sc;
    static const uint8_t rc0[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, 0 };
    uint8_t file[160], off[15], pkt[256], dec[1024], mtype, frame[LWAC_DATA_HDR_LEN + 30];
    size_t dlen, n;
    int64_t t = lwac_mono_ms(), at;
    int plen, i;
    FILE *fp;

    memset(&app, 0, sizeof(app));
    memset(&sc, 0, sizeof(sc));
    n = t_radio_update(file, 2);
    memcpy(off, file, 15);
    n += t_add_wlan(file + n, 1);
    n += t_add_wlan(file + n, 2);
    n += t_radio_update(file + n, 1);
    fp = fopen("/tmp/test_lwac.stops", "wb");
    fwrite(file, 1, n, fp);
    fclose(fp);
    app.replay_path = "/tmp/test_lwac.stops";
    app.test_sb_send = sim_sb_send;
    app.test_nb_send = sim_nb_send;
    app.test_ctx = &sc;
    app.sb.keyed = app.nb.keyed = app.nb.enabled = app.nb.online = 1;
    app.sb.state = app.nb.state = LWAC_ST_RUN;
    app.sb.disc_req_len = app.sb.join_req_len = 64;
    app.sb.applied_wlan_valid[0] = app.sb.applied_wlan_valid[1] = 1;
    app.sb.applied_wlan_id[0] = 1;
    app.sb.applied_wlan_id[1] = 2;
    app.nb.last_rx_ms = app.nb.last_echo_sent_ms = app.nb.last_ka_sent_ms = t;

    /* Nobody asks: an echo every 15 s, as before */
    for (at = t; at < t + 14000; at += 250)
        lwac_nb_tick(&app, at);
    assert(sc.nb_ctrl_cnt == 0 && app.nb.online);

    /* Data frames (status & 0x2000 == 0) relay northbound for tunnelled WLANs; stamgr/mgmt stay local */
    memset(frame, 0, sizeof(frame));
    lw_put_be16(frame + 2, 30);
    frame[LWAC_DATA_HDR_LEN] = 0x08;
    lwac_sb_handle_data(&app, frame, sizeof(frame));
    assert(sc.nb_data_cnt == 1);
    lw_put_be16(frame + 4, 0x2000);
    frame[LWAC_DATA_HDR_LEN] = 0xb0;
    lwac_sb_handle_data(&app, frame, sizeof(frame));
    assert(sc.nb_data_cnt == 1);
    app.pending_cfg_resp = 1;
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_REMOTE_IPC, 7, rc0, 7, pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    sc.sb_ctrl_cnt = 0; /* that message went on to the AP */
    app.nb.last_rx_ms = app.nb.last_echo_sent_ms = t;
    for (at = t; app.nb.online && at < t + 20000; at += 250)
        lwac_nb_tick(&app, at);
    assert(!app.nb.online && at - t <= 10250 && sc.nb_ctrl_cnt == 4);
    app.pending_cfg_resp = 0;
    /* The AP had its networks and its radio on the air: nothing is set again */
    assert(!app.replay && sc.sb_ctrl_cnt == 0);

    /* It stops with the radio off the air and the second network missing */
    app.sb.applied_wlan_valid[1] = 0;
    app.nb.online = app.nb.keyed = 1;
    app.nb.state = LWAC_ST_RUN;
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_CFG_UPD_REQ, 9, off + 3, 12, pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(app.sb.radios_off == 1 && sc.sb_ctrl_cnt == 1);
    app.nb.last_rx_ms = app.nb.last_echo_sent_ms = t;
    for (at = t; app.nb.online && at < t + 20000; at += 250)
        lwac_nb_tick(&app, at);
    assert(!app.nb.online && at - t <= 10250 && app.replay && sc.sb_ctrl_cnt == 2);
    plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_CFG_UPD_RSP, app.replay_seq, rc0, 7, pkt);
    lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
    sim_dec_ctrl(&app.sb.keys, sc.last_sb_ctrl, sc.last_sb_ctrl_len, &mtype, dec, &dlen);
    assert(mtype == LWAPP_MSG_WLAN_REQ && dec[7] == 2); /* the first one it has */
    plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_WLAN_RSP, app.replay_seq, rc0, 7, pkt);
    lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(app.sb.radios_off == 0);
    plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_CFG_UPD_RSP, app.replay_seq, rc0, 7, pkt);
    lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(!app.replay && app.script_runs == 3 && sc.sb_ctrl_cnt == 4);
    for (i = 0, n = 0; i < LWAC_MAX_WLANS; i++)
        n += (size_t)app.sb.applied_wlan_valid[i];
    assert(n == 2);
    remove("/tmp/test_lwac.stops");
    printf("PASS test_controller_stops\n");
}

static size_t t_radios(uint8_t *m, uint8_t state0, uint8_t state1)
{
    size_t n = t_radio_update(m, state0);
    lw_put_be16(m + 1, 17);
    m[n] = LWAPP_EL_ADMIN_STATE; lw_put_be16(m + n + 1, 2); m[n + 3] = 1; m[n + 4] = state1;
    return n + 5;
}

static size_t t_key(uint8_t *m, uint8_t radio, uint16_t id)
{
    memset(m, 0, 49);
    m[0] = LWAPP_MSG_WLAN_REQ; lw_put_be16(m + 1, 46);
    m[3] = LWAPP_EL_UPD_WLAN; lw_put_be16(m + 4, 43); m[6] = radio; lw_put_be16(m + 7, id);
    return 49;
}

static void t_file(const uint8_t *id, const uint8_t *m, size_t n)
{
    uint8_t head[39] = { LWAC_FILE_FOR, 0, 36 };
    FILE *fp = fopen("/tmp/test_lwac.rest", "wb");
    if (id) {
        memcpy(head + 3, id, 32);
        lw_put_be32(head + 35, (uint32_t)n);
        fwrite(head, 1, 39, fp);
    }
    fwrite(m, 1, n, fp);
    fclose(fp);
}

/* What goes to the AP, each message answered: type and first element's place, one letter each: s settings, a added network, k key */
static const char *t_drain(struct lwac_app *app, struct sim_ctx *sc, uint8_t result, uint8_t last[1024])
{
    static char seen[32];
    uint8_t rc[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, result }, pkt[256], mtype;
    size_t dlen, n = 0;
    while (app->replay && n < 30) {
        int plen;
        sim_dec_ctrl(&app->sb.keys, sc->last_sb_ctrl, sc->last_sb_ctrl_len, &mtype, last, &dlen);
        seen[n++] = mtype == LWAPP_MSG_CFG_UPD_REQ ? 's' : last[0] == LWAPP_EL_ADD_WLAN ? 'a' : 'k';
        plen = sim_enc_ctrl(app->sb.sid, &app->sb.keys, (uint8_t)(mtype + 1), app->replay_seq, rc, 7, pkt);
        lwac_sb_handle_ctrl(app, pkt, (size_t)plen);
    }
    seen[n] = 0;
    return seen;
}

/* Whether a start without the controller has the file, which begins with an update, and not the networks of the cache */
static int t_uses_file(struct lwac_app *app)
{
    return lwac_replay_start(app) == 0 && app->replay[0] == LWAPP_MSG_CFG_UPD_REQ;
}

/* The controller stopped in the middle of the set-up: what is set of the file, and what is not */
static void test_rest_of_setup(void)
{
    static struct lwac_app app, back;
    static struct sim_ctx sc;
    static const uint8_t cfg[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, 0 };
    uint8_t file[600], off[20], pkt[256], last[1024], plan[3 + 32 + 2 * 39], id[32], other[32], h[32];
    size_t n, keys_at, add2;
    int plen;
    struct sockaddr_in a, b;

    memset(id, 0x31, 32);
    memset(other, 0x32, 32);
    memset(&app, 0, sizeof(app));
    memset(&sc, 0, sizeof(sc));
    app.replay_path = "/tmp/test_lwac.rest";
    app.cache_path = "/tmp/test_lwac_rest.cache";
    app.test_sb_send = sim_sb_send;
    app.test_nb_send = sim_nb_send;
    app.test_ctx = &sc;
    app.sb.keyed = app.nb.keyed = app.nb.enabled = app.nb.online = 1;
    app.sb.state = app.nb.state = LWAC_ST_RUN;
    app.cache.valid = 1;
    app.cache.cfg_resp_len = 7;
    memcpy(app.cache.cfg_resp, cfg, 7);
    /* radios off; network 1 on radio 0 with a key; network 2 on radio 0 with a key; radios on */
    n = t_radios(file, 2, 2);
    memcpy(off, file, 20);
    n += t_add_wlan(file + n, 1);
    keys_at = n;
    n += t_key(file + n, 0, 1);
    add2 = n;
    n += t_add_wlan(file + n, 2);
    n += t_key(file + n, 0, 2);
    n += t_radios(file + n, 1, 1);
    t_file(NULL, file, n);

    /* Radio 1 works with a network of its own, radio 0 is off and has network 1 */
    app.sb.applied_wlan_valid[0] = app.sb.applied_wlan_valid[1] = 1;
    app.sb.applied_wlan_id[0] = 1;
    app.sb.applied_wlan_radio[1] = 1;
    app.sb.applied_wlan_id[1] = 9;
    app.sb.radios_off = 1;
    lwac_replay_finish(&app);
    sim_dec_ctrl(&app.sb.keys, sc.last_sb_ctrl, sc.last_sb_ctrl_len, &h[0], last, &n);
    assert(last[11] == 2 && last[16] == 1);                     /* radio 1 stays on the air */
    assert(strcmp(t_drain(&app, &sc, 0, last), "saks") == 0);   /* network 2 with its key, not the key of 1 */
    assert(app.sb.radios_off == 0 && app.sb.applied_wlan_valid[2] && app.sb.applied_wlan_id[2] == 2);

    /* Nothing is missing: nothing is sent, also with every radio on */
    lwac_replay_finish(&app);
    assert(!app.replay);
    /* Network 2 is gone since: without a plan the file does not put it back on an AP that is on the air */
    app.sb.applied_wlan_valid[2] = 0;
    lwac_replay_finish(&app);
    assert(!app.replay);

    /* The plan: network 2 is another one by now, network 1 is as in the file */
    memset(plan, 0, sizeof(plan));
    plan[0] = LWAC_EL_PLAN; lw_put_be16(plan + 1, 32); memcpy(plan + 3, id, 32);
    plan[35] = LWAC_EL_PLANNED; lw_put_be16(plan + 36, 36); lw_put_be16(plan + 39, 1);
    lwac_hash_wlan(file + 20 + 3, 62, h, plan + 41);
    plan[74] = LWAC_EL_PLANNED; lw_put_be16(plan + 75, 36); lw_put_be16(plan + 78, 2);
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAC_MSG_STORED, 5, plan, sizeof(plan), pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(app.cache.plan.known && app.cache.plan.count == 2 && sc.last_nb_ctrl[6] == LWAC_MSG_STORED_RSP && sc.last_nb_ctrl[7] == 5);
    assert(lwac_cache_load(&back.cache, app.cache_path) == 0 && memcmp(&back.cache.plan, &app.cache.plan, sizeof(app.cache.plan)) == 0);
    n = add2 + 65 + 49 + 20;
    t_file(id, file, n);
    memset(app.sb.applied_wlan_valid, 0, sizeof(app.sb.applied_wlan_valid));
    lwac_replay_finish(&app);
    assert(strcmp(t_drain(&app, &sc, 0, last), "saks") == 0 && app.sb.applied_wlan_valid[0] && app.sb.applied_wlan_id[0] == 1 && !app.sb.applied_wlan_valid[1]);

    /* On an AP whose radios are never turned off a missing network is added, and refused it is not the AP's */
    app.sb.applied_wlan_valid[0] = 0;
    app.sb.applied_wlan_valid[1] = 1;
    app.sb.applied_wlan_radio[1] = 1;
    app.sb.applied_wlan_id[1] = 9;
    lwac_replay_finish(&app);
    assert(strcmp(t_drain(&app, &sc, 1, last), "saks") == 0 && !app.sb.applied_wlan_valid[0]);

    /* A file of before a change of the settings: only the radio goes on, with the controller's own message */
    t_file(other, file, n);
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_CFG_UPD_REQ, 9, off + 3, 17, pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(app.sb.radios_off == 3 && app.sb.off_upd);
    lwac_replay_finish(&app);
    assert(strcmp(t_drain(&app, &sc, 0, last), "s") == 0 && last[11] == 1 && last[16] == 1 && !app.sb.radios_off);
    assert(!t_uses_file(&app));
    /* One without the digest is taken as in v0.1.19 */
    t_file(NULL, file, n);
    assert(t_uses_file(&app));

    /* A new join of the AP, and the controller's return, end it */
    lwac_sb_leave(&app);
    assert(!app.replay);
    app.sb.keyed = 1;
    app.sb.state = LWAC_ST_RUN;
    assert(t_uses_file(&app));
    app.nb.online = 0;
    app.nb.state = LWAC_ST_CONFIG;
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_CFG_RESP, 1, cfg, 7, pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(app.nb.online && !app.replay);
    /* It was another configuration: until its plan comes no file is used, and the networks are those planned last */
    t_file(id, file, n);
    assert(app.cache.plan.known && app.cache.plan.count == 2 && !t_uses_file(&app));
    assert(lwac_cache_note_plan(&app.cache, plan, sizeof(plan)) == 1 && t_uses_file(&app));
    lwac_replay_stop(&app);

    /* Ends early, at a message's end and with the digest in the middle of one: not used */
    t_file(NULL, file, keys_at);
    assert(!t_uses_file(&app));
    t_file(id, file, n);
    assert(truncate("/tmp/test_lwac.rest", (off_t)(39 + keys_at)) == 0 && !t_uses_file(&app));
    remove("/tmp/test_lwac.rest");

    /* Without the file: a network that the AP refuses it does not have */
    app.sb.keyed = 1;
    app.sb.out_seq = 0;
    memset(&app.sb.applied_wlan_valid, 0, sizeof(app.sb.applied_wlan_valid));
    memset(app.cache.wlans, 0, sizeof(app.cache.wlans)); /* the file's are in it by now */
    app.cache.wlans[0].used = 1;
    app.cache.wlans[0].wlan_id = 1;
    app.cache.wlans[0].len = 62;
    memcpy(app.cache.wlans[0].data, file + 23, 62);
    app.cache.wlans[1] = app.cache.wlans[0]; /* another network by now, and one that is gone */
    app.cache.wlans[1].wlan_id = 2;
    app.cache.wlans[2] = app.cache.wlans[0];
    app.cache.wlans[2].wlan_id = 3;
    lwac_sb_replay_offline_config(&app);
    assert(strcmp(t_drain(&app, &sc, 1, last), "a") == 0 && !app.sb.applied_wlan_valid[0]);
    lwac_sb_replay_offline_config(&app);
    assert(strcmp(t_drain(&app, &sc, 0, last), "a") == 0 && app.sb.applied_wlan_valid[0] && !app.sb.applied_wlan_valid[1]);

    /* The controller counts as there by what decrypts, and by its own address and port */
    app.nb.last_rx_ms = 5;
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_REMOTE_IPC, 2, cfg, 7, pkt);
    pkt[plen - 1] ^= 1;
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(app.nb.last_rx_ms == 5);
    memset(&a, 0, sizeof(a));
    a.sin_addr.s_addr = 1;
    a.sin_port = 2;
    b = a;
    assert(lwac_nb_is_from(&app.nb, &a, &b) && !app.nb.told_other);
    b.sin_port = 3;
    assert(!lwac_nb_is_from(&app.nb, &a, &b) && app.nb.told_other);
    b = a;
    b.sin_addr.s_addr = 9;
    assert(!lwac_nb_is_from(&app.nb, &a, &b));
    remove("/tmp/test_lwac_rest.cache");
    printf("PASS test_rest_of_setup\n");
}

/* Without a file that fits: the rest of the set-up from the cache, and a port set since the join */
static void test_without_file(void)
{
    static struct lwac_app app, back;
    static struct sim_ctx sc;
    static uint8_t cfg[3 + 4 + 3244], msg[35 + 39 + 3 + 4 + 3300], pkt[4096];
    uint8_t net[65], off[20], last[1024], h[32], *set = msg + 74;
    uint8_t type;
    size_t n;
    int plen, i;
    memset(&app, 0, sizeof(app));
    memset(&sc, 0, sizeof(sc));
    app.replay_path = "/tmp/test_lwac.none";
    app.cache_path = "/tmp/test_lwac_none.cache";
    app.test_sb_send = sim_sb_send;
    app.test_nb_send = sim_nb_send;
    app.test_ctx = &sc;
    app.sb.keyed = app.nb.keyed = app.nb.enabled = app.nb.online = 1;
    app.sb.state = app.nb.state = LWAC_ST_RUN;
    app.cache.profile = LWAC_PROF_ZD1051;
    cfg[0] = LWAPP_EL_VENDOR; lw_put_be16(cfg + 1, 4 + 3244); lw_put_be32(cfg + 3, 0x00168168u);
    lw_put_be16(cfg + 7, 0x000a); lw_put_be16(cfg + 9, 3240);
    cfg[7 + 0x551] = 1;
    assert(lwac_cache_set_cfg_resp(&app.cache, cfg, sizeof(cfg)) == 1);
    memcpy(app.sb.applied_cfg_hash, app.cache.cfg_resp_hash, 32);
    app.sb.applied_cfg_valid = 1;
    t_add_wlan(net, 1);
    for (i = 0; i < 2; i++) {               /* network 2 is gone */
        app.cache.wlans[i].used = app.cache.wlans[i].have_gtk = 1;
        app.cache.wlans[i].wlan_id = (uint16_t)(1 + i);
        app.cache.wlans[i].len = 62;
        memcpy(app.cache.wlans[i].data, net + 3, 62);
        app.cache.wlans[i].data[7] = (uint8_t)(1 + i);
    }
    /* Its plan, and port 0 with sign-in (0x5a1) by now, the controller's address still the AP's own */
    msg[0] = LWAC_EL_PLAN; lw_put_be16(msg + 1, 32); msg[3] = 1;
    msg[35] = LWAC_EL_PLANNED; lw_put_be16(msg + 36, 36); lw_put_be16(msg + 39, 1);
    lwac_hash_wlan(net + 3, 62, h, msg + 41);
    memcpy(set, cfg, sizeof(cfg));
    set[0] = LWAC_EL_SETTINGS;
    set[7 + 0x5a1] = 3; set[7 + 0x550] = 1; set[7 + 0x551] = 0;
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAC_MSG_STORED, 5, msg, 74 + sizeof(cfg), pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    sim_dec_ctrl(&app.nb.keys, sc.last_nb_ctrl, sc.last_nb_ctrl_len, &type, last, &n);
    assert(type == LWAC_MSG_STORED_RSP && last[6] == 0);
    assert(app.cache.cfg_resp[7 + 0x5a1] == 3 && app.cache.cfg_resp[7 + 0x550] == 0 && app.cache.cfg_resp[7 + 0x551] == 1);
    assert(lwac_cache_load(&back.cache, app.cache_path) == 0 && back.cache.cfg_resp[7 + 0x5a1] == 3 && back.cache.plan.count == 1);
    /* The controller's next Configure Response has it too: neither another configuration nor a reason to join again */
    cfg[7 + 0x5a1] = 3;
    assert(lwac_cache_set_cfg_resp(&app.cache, cfg, sizeof(cfg)) == 0 && memcmp(app.sb.applied_cfg_hash, app.cache.cfg_resp_hash, 32) == 0);
    /* Longer, with mesh on: what follows it moves. Then one that does not fit, and one that is not written: the controller hears it */
    app.cache.cfg_resp[app.cache.cfg_resp_len++] = LWAPP_EL_VENDOR;
    app.cache.cfg_resp[app.cache.cfg_resp_len++] = 0;
    app.cache.cfg_resp[app.cache.cfg_resp_len++] = 1;
    app.cache.cfg_resp[app.cache.cfg_resp_len++] = 9;
    lw_put_be16(set + 1, 4 + 3244 + 56);
    set[3 + 4 + 3244 + 55] = 6;
    assert(lwac_cache_note_settings(&app.cache, set, 3 + 4 + 3300) == 1 && app.cache.cfg_resp_len == 3 + 4 + 3300 + 4);
    assert(app.cache.cfg_resp[3 + 4 + 3244 + 55] == 6 && app.cache.cfg_resp[3 + 4 + 3300] == LWAPP_EL_VENDOR && app.cache.cfg_resp[3 + 4 + 3300 + 3] == 9);
    lw_put_be16(set + 1, 4 + 3244);
    set[7 + 0x5a1] = 0;
    for (i = 0; i < 2; i++) {
        if (i) {
            app.cache_path = "/tmp/no-such-directory/cache";
        } else {    /* no room for 56 bytes more */
            lw_put_be16(set + 1, 4 + 3244 + 56);
            app.cache.cfg_resp_len = LWAC_MAX_CFG_RESP;
            memcpy(app.cache.cfg_resp, cfg, sizeof(cfg));
            app.cache.cfg_resp[sizeof(cfg)] = 5;
            lw_put_be16(app.cache.cfg_resp + sizeof(cfg) + 1, (uint16_t)(LWAC_MAX_CFG_RESP - sizeof(cfg) - 3));
        }
        plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAC_MSG_STORED, 6, msg, i ? 74 + sizeof(cfg) : 74 + 3 + 4 + 3300, pkt);
        lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
        sim_dec_ctrl(&app.nb.keys, sc.last_nb_ctrl, sc.last_nb_ctrl_len, &type, last, &n);
        assert(type == LWAC_MSG_STORED_RSP && last[6] == 1 && app.cache.cfg_resp[7 + 0x5a1] == (i ? 0 : 3));
        lw_put_be16(set + 1, 4 + 3244);
    }
    /* Told again it is written, though it is nothing new */
    app.cache_path = "/tmp/test_lwac_none.cache";
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAC_MSG_STORED, 7, msg, 74 + sizeof(cfg), pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    sim_dec_ctrl(&app.nb.keys, sc.last_nb_ctrl, sc.last_nb_ctrl_len, &type, last, &n);
    assert(last[6] == 0 && lwac_cache_load(&back.cache, app.cache_path) == 0 && back.cache.cfg_resp[7 + 0x5a1] == 0);

    /* The AP joined again for other settings and has no network yet; then with the radios off, too */
    lwac_replay_finish(&app);
    assert(strcmp(t_drain(&app, &sc, 0, last), "ak") == 0 && app.sb.applied_wlan_valid[0] && !app.sb.applied_wlan_valid[1]);
    lwac_replay_finish(&app);
    assert(!app.replay);
    app.sb.applied_wlan_valid[0] = 0;
    t_radios(off, 2, 2);
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_CFG_UPD_REQ, 9, off + 3, 17, pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    lwac_replay_finish(&app);
    assert(strcmp(t_drain(&app, &sc, 0, last), "aks") == 0 && !app.sb.radios_off);

    /* An open network that is not open any more stays out, one with a key is better than none, and none with Tunnel comes */
    msg[41] ^= 1;
    assert(lwac_cache_note_plan(&app.cache, msg, 74) == 1);
    app.sb.applied_wlan_valid[0] = 0;
    lwac_replay_finish(&app);
    assert(!app.replay);
    app.cache.wlans[0].data[5] = 0x10;
    lwac_replay_finish(&app);
    assert(strcmp(t_drain(&app, &sc, 0, last), "aks") == 0);
    app.cache.wlans[0].data[5] = 0;
    app.sb.applied_wlan_valid[0] = 0;
    msg[73] = LWAC_NET_OPEN;
    assert(lwac_cache_note_plan(&app.cache, msg, 74) == 1);
    lwac_replay_finish(&app);
    assert(strcmp(t_drain(&app, &sc, 0, last), "aks") == 0);
    app.sb.applied_wlan_valid[0] = 0;
    msg[41] ^= 1;
    msg[73] = LWAC_NET_TUNNEL;
    assert(lwac_cache_note_plan(&app.cache, msg, 74) == 1);
    lwac_replay_finish(&app);
    assert(!app.replay);
    msg[73] = 0;
    assert(lwac_cache_note_plan(&app.cache, msg, 74) == 1);

    /* The file has network 1 as it was, and not one that came after it: both come from the cache */
    app.cache.wlans[1].data[30] = 4;
    msg[74] = LWAC_EL_PLANNED; lw_put_be16(msg + 75, 36); lw_put_be16(msg + 78, 2); msg[112] = 0;
    lwac_hash_wlan(app.cache.wlans[1].data, 62, h, msg + 80);
    assert(lwac_cache_note_plan(&app.cache, msg, 113) == 1);
    app.replay_path = "/tmp/test_lwac.rest";
    net[40] = 1;
    t_file(app.cache.plan.id, net, 65);
    lwac_replay_finish(&app);
    assert(strcmp(t_drain(&app, &sc, 0, last), "akaks") == 0 && app.sb.applied_wlan_valid[0] && app.sb.applied_wlan_valid[1]);
    assert(memcmp(app.sb.applied_wlan_plain[0], msg + 41, 32) == 0);
    remove("/tmp/test_lwac.rest");
    net[40] = 0;

    /* A network as planned leaves the plan, another one ends it */
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_WLAN_REQ, 10, net + 3, 62, pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(app.cache.plan.known);
    net[30] = 7;
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_WLAN_REQ, 11, net + 3, 62, pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(!app.cache.plan.known && lwac_cache_load(&back.cache, app.cache_path) == 0 && !back.cache.plan.known);
    remove("/tmp/test_lwac_none.cache");
    printf("PASS test_without_file\n");
}

/* 16 networks on each radio */
static void test_many_networks(void)
{
    static struct lwac_app app;
    static struct sim_ctx sc;
    static uint8_t file[40 + 33 * 65], plan[35 + 33 * 39];
    uint8_t id[32], h[32], last[1024];
    size_t n, p;
    int i, set = 0;
    memset(&app, 0, sizeof(app));
    memset(&sc, 0, sizeof(sc));
    memset(id, 0x33, 32);
    app.replay_path = "/tmp/test_lwac.rest";
    app.test_sb_send = sim_sb_send;
    app.test_nb_send = sim_nb_send;
    app.test_ctx = &sc;
    app.sb.keyed = 1;
    app.sb.state = LWAC_ST_RUN;
    app.sb.radios_off = 3;
    plan[0] = LWAC_EL_PLAN; lw_put_be16(plan + 1, 32); memcpy(plan + 3, id, 32);
    n = t_radios(file, 2, 2);
    for (i = 0; i < 33; i++) {
        p = 35 + (size_t)i * 39;
        t_add_wlan(file + n, (uint16_t)(1 + i % 16));
        file[n + 6] = (uint8_t)(i / 16);
        plan[p] = LWAC_EL_PLANNED; lw_put_be16(plan + p + 1, 36);
        plan[p + 3] = (uint8_t)(i / 16); lw_put_be16(plan + p + 4, (uint16_t)(1 + i % 16));
        lwac_hash_wlan(file + n + 3, 62, h, plan + p + 6);
        if (i < 32)
            n += 65;
    }
    n += t_radios(file + n, 1, 1);
    t_file(id, file, n);
    assert(lwac_cache_note_plan(&app.cache, plan, 35 + 32 * 39) == 1 && app.cache.plan.count == 32);
    lwac_replay_finish(&app);
    assert(app.replay);
    while (app.replay)
        t_drain(&app, &sc, 0, last);
    for (i = 0; i < LWAC_MAX_WLANS; i++)
        set += app.sb.applied_wlan_valid[i];
    assert(set == 32 && sc.sb_ctrl_cnt == 34 && !app.sb.radios_off);
    lwac_replay_finish(&app);           /* none is missing */
    assert(!app.replay && sc.sb_ctrl_cnt == 34);
    /* One that does not fit is none, rather than half of one */
    assert(lwac_cache_note_plan(&app.cache, plan, sizeof(plan)) == 1 && !app.cache.plan.known && !app.cache.plan.count);
    remove("/tmp/test_lwac.rest");
    printf("PASS test_many_networks\n");
}

/* A gap of five seconds is not the end of the controller, whatever was lost before it */
static void test_gap(void)
{
    static struct lwac_app app;
    static struct sim_ctx sc;
    static const uint8_t rc0[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, 0 };
    uint8_t pkt[256], none[35];
    int64_t t = lwac_mono_ms(), at;
    int plen;
    memset(&app, 0, sizeof(app));
    memset(&sc, 0, sizeof(sc));
    app.test_nb_send = sim_nb_send;
    app.test_ctx = &sc;
    app.sb.keyed = app.nb.keyed = app.nb.enabled = app.nb.online = 1;
    app.sb.state = app.nb.state = LWAC_ST_RUN;
    app.sb.disc_req_len = app.sb.join_req_len = 64;
    app.nb.missed_echo = 3;                     /* three of the slow ones went unanswered */
    app.nb.last_rx_ms = t - 50000;
    app.nb.last_echo_sent_ms = t - 5000;
    app.sb.radios_off = 1;
    for (at = t; at < t + 7750; at += 250)
        lwac_nb_tick(&app, at);
    assert(app.nb.online && sc.nb_ctrl_cnt == 4);
    /* any message of the controller starts the count anew */
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_REMOTE_IPC, 7, rc0, 7, pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(!app.nb.missed_echo && !app.nb.probing);
    /* and without one it ends after four */
    app.nb.last_rx_ms = t - 50000;
    sc.nb_ctrl_cnt = 0;
    for (at = t; app.nb.online && at < t + 20000; at += 250)
        lwac_nb_tick(&app, at);
    assert(!app.nb.online && sc.nb_ctrl_cnt == 4 && at - t >= 8000 && at - t <= 8250);
    /* An answer to the question for the plan that got lost: it is asked again with the echoes, until a plan came */
    app.nb.online = app.nb.keyed = 1;
    app.nb.state = LWAC_ST_RUN;
    app.nb.missed_echo = app.sb.radios_off = 0;
    app.nb.last_rx_ms = app.nb.last_echo_sent_ms = t;
    sc.nb_ctrl_cnt = 0;
    lwac_nb_tick(&app, t + 15000);
    assert(sc.nb_ctrl_cnt == 2 && sc.nb_types[0] == LWAPP_MSG_ECHO_REQ && sc.nb_types[1] == LWAC_MSG_STORED);
    memset(none, 0, sizeof(none));
    none[0] = LWAC_EL_PLAN; lw_put_be16(none + 1, 32);
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAC_MSG_STORED, 8, none, sizeof(none), pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    app.nb.last_rx_ms = t + 29000;
    sc.nb_ctrl_cnt = 0;
    lwac_nb_tick(&app, t + 30000);
    assert(sc.nb_ctrl_cnt == 1 && sc.nb_types[0] == LWAPP_MSG_ECHO_REQ);
    printf("PASS test_gap\n");
}

/* The AP's connection to port 443 of our address reaches a port of its own, and the answer comes from 443 */
static void test_pass_turn(void)
{
    static struct lwac_transport tr;
    /* 169.254.18.1:40000 -> 169.254.18.2:443, SYN; the checksum is right */
    uint8_t p[40] = { 0x45,0,0,40, 0,1,0x40,0, 64,6,0,0, 169,254,18,1, 169,254,18,2,
                      0x9c,0x40, 1,0xbb, 0,0,0,1, 0,0,0,0, 0x50,2,0x20,0, 0,0,0,0 };
    uint8_t q[40];
    uint32_t sum = 0;
    int i;
    memcpy(&tr.local_ip_n, p + 12, 4);
    memcpy(&tr.peer_ip_n, p + 16, 4);
    assert(lwac_pass_turn(&tr, p, 40) != 0);
    tr.pass_port = 0x8123;
    memcpy(q, p, 40);
    assert(lwac_pass_turn(&tr, q, 40) == 0);
    assert(q[15] == 2 && q[19] == 1 && lw_be16(q + 20) == 40000 && lw_be16(q + 22) == 0x8123);
    for (i = 12; i < 40; i += 2)
        sum += lw_be16(q + i);
    sum += 6 + 20;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    assert(sum == 0xffff);
    /* the answer: from 169.254.18.1:0x8123 to 169.254.18.2:40000 */
    memcpy(q, p, 40);
    lw_put_be16(q + 20, 0x8123);
    lw_put_be16(q + 22, 40000);
    assert(lwac_pass_turn(&tr, q, 40) == 0);
    assert(q[15] == 2 && q[19] == 1 && lw_be16(q + 20) == 443 && lw_be16(q + 22) == 40000);
    /* No other port, no other sender */
    memcpy(q, p, 40);
    lw_put_be16(q + 22, 21);
    assert(lwac_pass_turn(&tr, q, 40) != 0);
    memcpy(q, p, 40);
    q[15] = 9;
    assert(lwac_pass_turn(&tr, q, 40) != 0);
    /* Bridge mode reuses pass_port turning identically and reports br_fd via fd(0) */
    tr.mode = LWAC_MODE_BRIDGE;
    tr.br_fd = 42;
    assert(lwac_transport_fd(&tr, 0) == 42 && lwac_transport_fd(&tr, 1) == -1 && lwac_transport_fd(&tr, 2) == -1);
    memcpy(q, p, 40);
    assert(lwac_pass_turn(&tr, q, 40) == 0);
    assert(q[15] == 2 && q[19] == 1 && lw_be16(q + 20) == 40000 && lw_be16(q + 22) == 0x8123);
    printf("PASS test_pass_turn\n");
}

/* Other firmware and another configuration reach the AP only in a join of its own */
static void test_join_again(void)
{
    static struct lwac_app app;
    static struct sim_ctx sc;
    static const uint8_t own[8] = { 200,15,6,212, 0,0,0,27 }, other[8] = { 200,15,6,212, 0,0,0,14 };
    static const uint8_t img[4] = { 33, 0, 1, 0x11 }, cfg[7] = { LWAPP_EL_RESULT, 0, 4, 0,0,0,0 };
    uint8_t pkt[1024], dec[1024], mtype;
    size_t dlen;
    int plen;

    memset(&app, 0, sizeof(app));
    memset(&sc, 0, sizeof(sc));
    app.cache_path = "/tmp/test_lwac_again.cache";
    app.test_sb_send = sim_sb_send;
    app.test_nb_send = sim_nb_send;
    app.test_ctx = &sc;
    app.nb.enabled = 1;
    memset(app.nb.sid, 0x44, 4);
    memcpy(app.sb.ap_ver, own, 8);
    app.sb.state = LWAC_ST_RUN;
    app.sb.keyed = 1;
    memcpy(app.sb.cfg_req, cfg, 7);
    app.sb.cfg_req_len = 7;
    app.sb.chg_st_req_len = 5;

    /* Its own version: the AP's session goes on, and the configuration is asked for */
    sim_nb_join(&app, own);
    sim_dec_ctrl(&app.nb.keys, sc.last_nb_ctrl, sc.last_nb_ctrl_len, &mtype, dec, &dlen);
    assert(mtype == LWAPP_MSG_CFG_REQ && app.sb.keyed && !app.nb.online);
    assert(memcmp(sim_told(&app, &sc), own, 8) == 0);

    /* Another one: no configuration is asked for, the AP is left, and reads that version when it joins again */
    sim_nb_join(&app, other);
    assert(sc.last_nb_ctrl[6] == LWAPP_MSG_JOIN_ACK && app.sb.leaving && app.nb.online);
    assert(memcmp(sim_told(&app, &sc), other, 8) == 0);

    /* The AP's Image Request and the controller's pass, with no configuration on the session */
    app.sb.keyed = 1;
    app.sb.state = LWAC_ST_CONFIG;
    memset(app.sb.sid, 0x11, 4);
    memset(&app.sb.keys, 0x22, sizeof(app.sb.keys));
    plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_IMG_REQ, 3, img, 4, pkt);
    lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
    sim_dec_ctrl(&app.nb.keys, sc.last_nb_ctrl, sc.last_nb_ctrl_len, &mtype, dec, &dlen);
    assert(mtype == LWAPP_MSG_IMG_REQ && dlen == 4 && memcmp(dec, img, 4) == 0);
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_IMG_REQ, 0, img, 4, pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    sim_dec_ctrl(&app.sb.keys, sc.last_sb_ctrl, sc.last_sb_ctrl_len, &mtype, dec, &dlen);
    assert(mtype == LWAPP_MSG_IMG_REQ && sc.last_sb_ctrl[7] == 0 && dlen == 4);
    plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_IMG_RSP, 0, img, 4, pkt);
    lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(sc.last_nb_ctrl[6] == LWAPP_MSG_IMG_RSP);
    /* told once */
    assert(memcmp(sim_told(&app, &sc), own, 8) == 0);

    /* Another configuration than the AP runs: it is left, and gets it when it asks in its new session */
    sim_nb_join(&app, own);
    app.sb.state = LWAC_ST_RUN;
    app.sb.applied_cfg_valid = 1;
    sc.sb_ctrl_cnt = 0;
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_CFG_RESP, 1, cfg, 7, pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(sc.sb_ctrl_cnt == 0 && app.sb.leaving && app.nb.online && !app.sb.chg_st_req_len);
    /* Until then a command reaches it, its Echo Request gets no answer */
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_REMOTE_IPC, 9, cfg, 7, pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(sc.sb_ctrl_cnt == 1 && sc.last_sb_ctrl[6] == LWAPP_MSG_REMOTE_IPC);
    plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_ECHO_REQ, 8, NULL, 0, pkt);
    lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(sc.sb_ctrl_cnt == 1);
    sc.sb_ctrl_cnt = 0;
    app.sb.keyed = 1;
    app.sb.state = LWAC_ST_CONFIG;
    plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_CFG_REQ, 4, cfg, 7, pkt);
    lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(sc.last_nb_ctrl[6] == LWAPP_MSG_CFG_REQ);
    plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_CFG_RESP, 2, cfg, 7, pkt);
    lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(sc.sb_ctrl_cnt == 1 && sc.last_sb_ctrl[6] == LWAPP_MSG_CFG_RESP && sc.last_sb_ctrl[7] == 4 && app.sb.state == LWAC_ST_RUN);

    /* An AP that joined the controller itself is not joined for again until it is heard here */
    lwac_nb_reset(&app.nb);
    app.nb.next_action_ms = 0;
    app.sb.disc_req_len = app.sb.join_req_len = 64;
    app.sb.last_rx_ms = 100000;
    sc.nb_ctrl_cnt = 0;
    lwac_nb_tick(&app, 145000);
    assert(sc.nb_ctrl_cnt == 0);
    lwac_nb_tick(&app, 144999);
    assert(sc.nb_ctrl_cnt == 1 && sc.last_nb_ctrl[6] == LWAPP_MSG_DISC_REQ);
    unlink(app.cache_path);
}

/* A message of the AP with its elements, and with a MIC when there is a key for it */
static size_t u_msg(uint8_t *out, size_t cap, uint8_t type, const uint8_t sid[4], const uint8_t *el, size_t n, const uint8_t *mic)
{
    size_t len = LWAC_CTRL_HDR_LEN + n;
    memset(out, 0, LWAC_CTRL_HDR_LEN);
    out[0] = LWAPP_CTRL_FLAGS;
    out[6] = type;
    lw_put_be16(out + 8, (uint16_t)n);
    memcpy(out + 10, sid, 4);
    memcpy(out + LWAC_CTRL_HDR_LEN, el, n);
    if (mic)
        assert(lwac_append_psk_mic(out, len, cap, mic, &len) == 0);
    return len;
}

/* The value of an element in a message sent in the clear */
static const uint8_t *u_el(const uint8_t *dg, uint8_t type)
{
    size_t p = LWAC_CTRL_HDR_LEN, end = p + lw_be16(dg + 8);
    for (; p + 3 <= end; p += 3 + lw_be16(dg + p + 1))
        if (dg[p] == type)
            return dg + p + 3;
    return NULL;
}

/* Another network in the place of one with management frame protection and keys per VLAN has none of its keys */
static void test_replaced_network(void)
{
    static struct lwac_cache c;
    uint8_t add[3 + 100] = { LWAPP_EL_ADD_WLAN, 0, 100, 0, 0, 1 }, vk[3 + 113] = { LWAPP_EL_VENDOR, 0, 113, 0, 0x16, 0x81, 0x68, 0, 0x17, 0, 0, 1 };
    int changed, gtk_only;

    lw_put_be32(add + 3 + 5, 4);
    add[3 + 41] = 1;
    lw_put_be32(add + 3 + 54, 8);
    add[3 + 90] = 4;
    assert(lwac_cache_upsert_wlan(&c, 0, 1, add, sizeof(add), &changed, &gtk_only) == 0 && c.wlans[0].have_gtk && c.wlans[0].have_igtk);
    assert(lwac_cache_note_vlan_keys(&c, LWAPP_MSG_WLAN_REQ, vk, sizeof(vk)) == 1);
    /* The same again: they stay */
    lwac_cache_upsert_wlan(&c, 0, 1, add, sizeof(add), &changed, &gtk_only);
    assert(!changed && c.wlans[0].have_igtk && c.vkeys[0].used);
    lw_put_be32(add + 3 + 54, 0);
    lwac_cache_upsert_wlan(&c, 0, 1, add, sizeof(add), &changed, &gtk_only);
    assert(changed && c.wlans[0].have_gtk && !c.wlans[0].have_igtk && !c.vkeys[0].used);
}

/* An offline join names the channel each automatic radio is on, by the layout of its release; a chosen one is no change of the configuration */
static void test_channels(void)
{
    static struct lwac_app app;
    static const struct { enum lwac_profile prof; int fixed, mask; } rel[] = {
        { LWAC_PROF_ZD1051, 3, 27 }, { LWAC_PROF_ZD1031, 3, 27 }, { LWAC_PROF_ZD9123, 2, 26 } };
    static const uint8_t event[] = { LWAPP_EL_STATISTICS, 0, 4, 0, 0, 11, 0, LWAPP_EL_STATISTICS, 0, 4, 1, 0, 149, 0 };
    static const uint8_t off[] = { LWAPP_EL_STATISTICS, 0, 4, 1, 0, 0, 0 };
    uint8_t el[2 * 43], h[2][32], *two = el + 3, *five = el + 43 + 3;
    size_t i;

    app.channel_path = "/tmp/test_lwac.channels";
    unlink(app.channel_path);
    lwac_channel_load(&app);
    lwac_channel_note(&app, event, sizeof(event), 1000);
    lwac_channel_note(&app, off, sizeof(off), 2000);
    assert(app.channel[0] == 11 && app.channel[1] == 149);
    lwac_channel_tick(&app, 20000);
    assert(access(app.channel_path, F_OK) != 0);
    lwac_channel_tick(&app, 31000);
    app.channel[0] = app.channel[1] = 0;
    lwac_channel_load(&app);
    assert(app.channel[0] == 11 && app.channel[1] == 149);

    for (i = 0; i < sizeof(rel) / sizeof(rel[0]); i++) {
        app.cache.profile = rel[i].prof;
        memset(el, 0, sizeof(el));
        el[0] = el[43] = LWAPP_EL_WLAN_RADIO;
        lw_put_be16(el + 1, 40); lw_put_be16(el + 43 + 1, 40);
        five[0] = 1;
        lw_put_be32(two + rel[i].mask, 0x1fff);
        /* 149 is bit 20 with a bit for 144 and bit 19 without */
        lw_put_be32(five + rel[i].mask + 4, 1u << (rel[i].prof == LWAC_PROF_ZD1051 ? 20 : 19));
        lwac_hash_cfg_resp(el, sizeof(el), rel[i].prof, h[0]);
        lwac_channel_keep(&app, el, sizeof(el));
        /* Without the AP's model the 9.12.3 radio stays as it was above 48 */
        assert(two[1] == 11 && five[1] == (rel[i].prof == LWAC_PROF_ZD9123 ? 0 : 149));
        lwac_hash_cfg_resp(el, sizeof(el), rel[i].prof, h[1]);
        assert(memcmp(h[0], h[1], 32) == 0);
        /* Not one the radio may not use, and not over one the user chose */
        lw_put_be32(five + rel[i].mask + 4, 0xff);
        two[1] = 6; two[rel[i].fixed] = 1; five[1] = 36;
        lwac_channel_keep(&app, el, sizeof(el));
        assert(two[1] == 6 && five[1] == 36);
        lwac_hash_cfg_resp(el, sizeof(el), rel[i].prof, h[0]);
        two[1] = 1;
        lwac_hash_cfg_resp(el, sizeof(el), rel[i].prof, h[1]);
        assert(memcmp(h[0], h[1], 32) != 0);
    }
    lw_put_be32(five + 26 + 4, 1u << 19);
    app.sb.cfg_req[0] = LWAPP_EL_BOARD_DATA; lw_put_be16(app.sb.cfg_req + 1, 26);
    app.sb.cfg_req_len = 29;
    memcpy(app.sb.cfg_req + 7, "zf7962", 6);
    lwac_channel_keep(&app, el, sizeof(el));
    assert(five[1] == 36);
    memcpy(app.sb.cfg_req + 7, "zf7982", 6);
    lwac_channel_keep(&app, el, sizeof(el));
    assert(five[1] == 149);
}

/* Unleashed 200.7: profile resolution, SysInfo 0x50e/0x50f, no channel 144 bit, and 10.1.2-equal mobile layouts */
static void test_unleashed_2007(void)
{
    static struct lwac_app app;
    static const uint8_t ver[8] = { 200,7,10,202, 0,0,0,145 }, sta[6] = { 2,0,0,0,7,1 };
    static const uint8_t key[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    uint8_t *cfg = calloc(1, 3 + 4 + 3151);
    uint8_t h[3][32], el[42], a[2][600], u[2][400];
    size_t na[2], nu[2];
    int off0 = 0, off1 = 0, i;
    struct lwac_wlan_auth w;

    assert(lwac_profile_from_ver(ver) == LWAC_PROF_UL2007 && lwac_profile_from_str("ul2007") == LWAC_PROF_UL2007);
    assert(strcmp(lwac_profile_name(LWAC_PROF_UL2007), "ul2007") == 0);
    assert(lwac_sysinfo_keep_ac_offset(LWAC_PROF_UL2007, &off0, &off1) == 0 && off0 == 0x50e && off1 == 0x50f);

    /* SysInfo: 3151 bytes, allow_all_ac=0 at 0x50e, keep_ap_ac=1 at 0x50f, SysInfo.Time at 0x0c masked in hash */
    assert(cfg);
    cfg[0] = LWAPP_EL_VENDOR; lw_put_be16(cfg + 1, 4 + 3151); lw_put_be32(cfg + 3, 0x00168168u);
    lw_put_be16(cfg + 7, 0x000a); lw_put_be16(cfg + 9, 3147);
    cfg[7 + 0x50e] = 1; cfg[7 + 0x551] = 7;
    assert(lwac_patch_sysinfo_keep_ac(cfg, 3 + 4 + 3151, LWAC_PROF_UL2007) == 1);
    assert(cfg[7 + 0x50e] == 0 && cfg[7 + 0x50f] == 1 && cfg[7 + 0x551] == 7 && cfg[7 + 0x550] == 0);
    lwac_hash_cfg_resp(cfg, 3 + 4 + 3151, LWAC_PROF_UL2007, h[0]);
    cfg[7 + 0x0f] = 5;
    lwac_hash_cfg_resp(cfg, 3 + 4 + 3151, LWAC_PROF_UL2007, h[1]);
    cfg[7 + 0x10] = 5;
    lwac_hash_cfg_resp(cfg, 3 + 4 + 3151, LWAC_PROF_UL2007, h[2]);
    assert(memcmp(h[0], h[1], 32) == 0 && memcmp(h[1], h[2], 32) != 0);
    free(cfg);

    /* Element 8 (39 B): channel 149 uses bit 19, channel 144 has no mask bit */
    memset(&app, 0, sizeof(app));
    app.cache.profile = LWAC_PROF_UL2007;
    memset(el, 0, sizeof(el));
    el[0] = LWAPP_EL_WLAN_RADIO; lw_put_be16(el + 1, 39);
    el[3 + 0] = 1;
    lw_put_be32(el + 3 + 31, 1u << 19);
    app.channel[1] = 149;
    lwac_channel_keep(&app, el, sizeof(el));
    assert(el[3 + 1] == 149);
    el[3 + 1] = 0;
    app.channel[1] = 144;
    lwac_channel_keep(&app, el, sizeof(el));
    assert(el[3 + 1] == 0);

    /* Mobile messages match 10.1.2 byte-for-byte (Add Mobile 93, Station 0x18, Update Mobile Param 321) */
    memset(&w, 0, sizeof(w));
    w.used = 1; w.radio = 1; w.wlan_id = 3; w.sec = LWAC_SEC_PSK; w.vlan = 1;
    memset(w.bssid, 0x42, 6);
    for (i = 0; i < 2; i++) {
        enum lwac_profile prof = i ? LWAC_PROF_UL2007 : LWAC_PROF_ZD1012;
        assert(lwac_build_add_mobile(prof, &w, sta, 5, 0x31, 10, 1, 0, (const uint8_t *)"\x8c\x12", 2,
                                     NULL, 0, NULL, 0, NULL, 0, a[i], sizeof(a[i]), &na[i]) == 0);
        assert(lwac_build_update_mobile_key(prof, &w, sta, key, 1000, 2000, u[i], sizeof(u[i]), &nu[i]) == 0);
    }
    assert(lw_be16(a[1] + 1) == 93 && na[0] == na[1] && memcmp(a[0], a[1], na[0]) == 0);
    assert(lw_be16(u[1] + 1) == 321 && nu[0] == nu[1] && memcmp(u[0], u[1], nu[0]) == 0);
    printf("PASS test_unleashed_2007\n");
}

static struct lwac_peer *test_add_peer(struct lwac_app *app, const uint8_t mac[6], uint8_t radio, uint16_t wlan_id, uint16_t aid)
{
    int i;
    for (i = 0; i < LWAC_MAX_PEERS; i++) {
        if (!app->peers[i].used) {
            struct lwac_peer *p = &app->peers[i];
            memset(p, 0, sizeof(*p));
            p->used = 1;
            p->radio = radio;
            p->wlan_id = wlan_id;
            p->aid = aid;
            p->since_ms = lwac_mono_ms();
            memcpy(p->mac, mac, 6);
            if (i >= app->peer_top)
                app->peer_top = i + 1;
            return p;
        }
    }
    assert(0);
    return NULL;
}

/* Unleashed 200.19: its layouts, the id of the join in element 45 and not in the header, the longer head of its reports */
static void test_unleashed_20019(void)
{
    static struct lwac_app app;
    static struct sim_ctx sc;
    static const uint8_t ver[8] = { 200,19,7,112, 0,0,1,0x7e }, sta[6] = { 2,0,0,0,9,1 };
    static const uint8_t trace[3][4] = { { 1,1,1,1 }, { 2,2,2,2 }, { 3,3,3,3 } }, join[4] = { 9,8,7,6 };
    uint8_t dg[1024], el[64], rk0[32], anonce[16], dec[1024], mtype, h[3][32], a[2][600];
    uint8_t *cfg = calloc(1, 3 + 4 + 3459);
    struct lwac_wlan_auth *w = &app.auth.wlans[0];
    struct lwac_keys k;
    uint32_t word;
    size_t n[2], len, p = 0;
    int i;

    assert(lwac_profile_from_ver(ver) == LWAC_PROF_UL20019 && lwac_profile_from_str("ul20019") == LWAC_PROF_UL20019);
    assert(strcmp(lwac_profile_name(LWAC_PROF_UL20019), "ul20019") == 0);

    /* Sys Info: the controller addresses stay, and only its clock (at 0x10) is no change of the configuration */
    assert(cfg);
    cfg[0] = LWAPP_EL_VENDOR; lw_put_be16(cfg + 1, 4 + 3459); lw_put_be32(cfg + 3, 0x00168168u);
    lw_put_be16(cfg + 7, 0x000a); lw_put_be16(cfg + 9, 3455);
    cfg[7 + 0x5d5] = 1; cfg[7 + 0x551] = 7;
    assert(lwac_patch_sysinfo_keep_ac(cfg, 3 + 4 + 3459, LWAC_PROF_UL20019) == 1);
    assert(cfg[7 + 0x5d5] == 0 && cfg[7 + 0x5d6] == 1 && cfg[7 + 0x551] == 7 && cfg[7 + 0x550] == 0);
    lwac_hash_cfg_resp(cfg, 3 + 4 + 3459, LWAC_PROF_UL20019, h[0]);
    cfg[7 + 0x13] = 5;
    lwac_hash_cfg_resp(cfg, 3 + 4 + 3459, LWAC_PROF_UL20019, h[1]);
    cfg[7 + 0x0d] = 5;
    lwac_hash_cfg_resp(cfg, 3 + 4 + 3459, LWAC_PROF_UL20019, h[2]);
    assert(memcmp(h[0], h[1], 32) == 0 && memcmp(h[1], h[2], 32) != 0);
    free(cfg);

    memset(&app, 0, sizeof(app));
    memset(&sc, 0, sizeof(sc));
    app.test_sb_send = sim_sb_send;
    app.test_nb_send = sim_nb_send;
    app.test_ctx = &sc;
    app.auth.profile = LWAC_PROF_UL20019; app.auth.has_profile = 1;
    w->used = 1; w->radio = 1; w->wlan_id = 3; w->sec = LWAC_SEC_PSK; w->vlan = 1;
    memset(w->bssid, 0x42, 6);

    /* Add Mobile: 101 bytes, the station element as on 200.15 */
    for (i = 0; i < 2; i++)
        assert(lwac_build_add_mobile(i ? LWAC_PROF_UL20019 : LWAC_PROF_UL20015, w, sta, 5, 0x31, 10, 1, 0, (const uint8_t *)"\x8c\x12", 2,
                                     NULL, 0, NULL, 0, NULL, 0, a[i], sizeof(a[i]), &n[i]) == 0);
    assert(lw_be16(a[0] + 1) == 94 && lw_be16(a[1] + 1) == 101 && n[1] == n[0] + 7);
    assert(memcmp(a[0] + 3, a[1] + 3, 94) == 0 && memcmp(a[1] + 97, "\0\0\0\0\0\0", 7) == 0 && memcmp(a[0] + 97, a[1] + 104, n[0] - 97) == 0);

    /* The join: keys from element 45, every answer under the id of the header it was asked with */
    memset(el, 0, sizeof(el));
    el[0] = LWAPP_EL_WTP_DESC; lw_put_be16(el + 1, 16); memcpy(el + 7, ver, 8);
    len = u_msg(dg, sizeof(dg), LWAPP_MSG_DISC_REQ, trace[0], el, 19, NULL);
    lwac_sb_handle_ctrl(&app, dg, len);
    assert(sc.last_sb_ctrl[6] == LWAPP_MSG_DISC_RESP && memcmp(sc.last_sb_ctrl + 10, trace[0], 4) == 0);
    el[19] = LWAPP_EL_SESSION_ID; lw_put_be16(el + 20, 4); memcpy(el + 22, join, 4);
    el[26] = LWAPP_EL_XNONCE; lw_put_be16(el + 27, 16); memset(el + 29, 0x21, 16);
    len = u_msg(dg, sizeof(dg), LWAPP_MSG_JOIN_REQ, trace[0], el, 45, NULL);
    lwac_sb_handle_ctrl(&app, dg, len);
    lwac_compute_rk0(app.sb.auto_psk, 32, join, app.sb.ap_mac, app.sb.ac_mac, rk0);
    assert(sc.last_sb_ctrl[6] == LWAPP_MSG_JOIN_RESP && memcmp(sc.last_sb_ctrl + 10, trace[0], 4) == 0);
    assert(lwac_verify_psk_mic(sc.last_sb_ctrl, sc.last_sb_ctrl_len, rk0 + 16));
    assert(memcmp(u_el(sc.last_sb_ctrl, LWAPP_EL_SESSION_ID), join, 4) == 0);
    lwac_aes_ecb_dec16(rk0, u_el(sc.last_sb_ctrl, LWAPP_EL_ANONCE), anonce);
    assert(lwac_derive_session_keys(app.sb.auto_psk, 32, join, app.sb.ap_mac, app.sb.ac_mac, anonce, el + 29, (const uint8_t *)"0123456789abcdef", &k) == 0);
    el[0] = LWAPP_EL_WNONCE; lw_put_be16(el + 1, 16); memcpy(el + 3, "0123456789abcdef", 16);
    len = u_msg(dg, sizeof(dg), LWAPP_MSG_JOIN_ACK, trace[0], el, 19, k.mic_key);
    app.replay = calloc(1, 8); /* of the session before */
    app.replay_len = 8;
    lwac_sb_handle_ctrl(&app, dg, len);
    assert(!app.replay);
    assert(app.sb.keyed && sc.last_sb_ctrl[6] == LWAPP_MSG_JOIN_CFM && memcmp(sc.last_sb_ctrl + 10, trace[0], 4) == 0);
    assert(lwac_verify_psk_mic(sc.last_sb_ctrl, sc.last_sb_ctrl_len, k.mic_key));
    assert(memcmp(u_el(sc.last_sb_ctrl, LWAPP_EL_SESSION_ID), join, 4) == 0);

    /* Afterwards what is sent unasked goes under the id of its Configure Request */
    len = (size_t)sim_enc_ctrl(trace[1], &k, LWAPP_MSG_CFG_REQ, 4, el, 19, dg);
    lwac_sb_handle_ctrl(&app, dg, len);
    sim_dec_ctrl(&k, sc.last_sb_ctrl, sc.last_sb_ctrl_len, &mtype, dec, &p);
    assert(mtype == LWAPP_MSG_CFG_RESP && sc.last_sb_ctrl[7] == 4 && memcmp(sc.last_sb_ctrl + 10, trace[1], 4) == 0 && app.sb.state == LWAC_ST_RUN);
    len = (size_t)sim_enc_ctrl(trace[2], &k, LWAPP_MSG_ECHO_REQ, 5, el, 0, dg);
    lwac_sb_handle_ctrl(&app, dg, len);
    assert(sc.last_sb_ctrl[6] == LWAPP_MSG_ECHO_RSP && memcmp(sc.last_sb_ctrl + 10, trace[2], 4) == 0);
    assert(lwac_sb_send_mob_req(&app, a[1], n[1]) == 0 && memcmp(sc.last_sb_ctrl + 10, trace[1], 4) == 0);

    /* The report that a client left, with either head */
    for (i = 0; i < 2; i++) {
        uint8_t rep[3 + 22 + 14];
        size_t head = i ? 22 : 18;
        memset(rep, 0, sizeof(rep));
        rep[0] = LWAPP_EL_VENDOR; lw_put_be16(rep + 1, (uint16_t)(head + 14));
        lw_put_be32(rep + 13, 0x02000036u); lw_put_be32(rep + 3 + head - 4, 14);
        memcpy(rep + 3 + head + 2, sta, 6); memcpy(rep + 3 + head + 8, w->bssid, 6);
        assert(lwac_ipc_body(rep, 3 + head + 14, &word, &p) == rep + 3 + head && word == 0x02000036u && p == 14);
        test_add_peer(&app, sta, w->radio, w->wlan_id, 1);
        assert(lwac_peer_find(&app, sta));
        lwac_peer_find(&app, sta)->since_ms -= 3000;
        lwac_sta_note_report(&app, rep, 3 + head + 14);
        assert(!lwac_peer_find(&app, sta));
    }

    /* A sign-in without the controller: its AP answers no association, so the program does, once the AP has the client */
    {
        static const uint8_t rsn[22] = { 48,20,1,0,0,15,0xac,4,1,0,0,15,0xac,4,1,0,0,15,0xac,2,0,0 };
        uint8_t f[128], ok[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, 0 }, m3[LWAC_MAX_EAPOL];
        struct lwac_sta_entry *s = NULL;
        app.nb.online = 0;
        app.sb.radios_off = 0;
        w->has_pmk = w->has_gtk = 1; w->gtk_id = 1;
        memcpy(w->rsn, rsn, 22); w->rsn_len = 22; w->rsn[20] = 0x28;
        memset(f, 0, sizeof(f));
        f[0] = 1 << 3; lw_put_be16(f + 4, 0x2003);
        memcpy(f + 6 + 4, w->bssid, 6); memcpy(f + 6 + 10, sta, 6); memcpy(f + 6 + 16, w->bssid, 6);
        lw_put_le16(f + 30, 0x31);
        f[34] = 1; f[35] = 2; f[36] = 0x8c; f[37] = 0x12;
        memcpy(f + 38, rsn, 22);
        lw_put_be16(f + 2, 60 - 6);
        sc.sb_data_cnt = sc.sb_ctrl_cnt = 0;
        lwac_sta_handle_data(&app, f, 60);
        assert(sc.sb_ctrl_cnt == 1 && !sc.sb_data_cnt);
        lwac_sta_handle_data(&app, f, 60);
        assert(sc.sb_ctrl_cnt == 1 && !sc.sb_data_cnt); /* the client's repeat */
        for (i = 0; i < LWAC_MAX_STAS; i++)
            if (app.stas[i].state == LWAC_STA_ADD)
                s = &app.stas[i];
        assert(s);
        n[0] = s->answer_len;
        assert(lw_le16(s->answer) == 0x31 && lw_le16(s->answer + 2) == 0 && lw_le16(s->answer + 4) == (0xc000 | s->aid));
        assert(n[0] == 10 && s->answer[6] == 1 && s->answer[7] == 2 && s->answer[8] == 0x8c && s->answer[9] == 0x12);
        lwac_sta_mob_answer(&app, s->mob_seq, ok, 7);
        assert(sc.sb_data_cnt == 2 && s->state == LWAC_STA_M1_SENT); /* the response, then message 1 */
        /* Message 3 has the beacon's RSN element, and on a WPA3 network the RSN extension element too */
        assert(lwac_beacon_rsnx(&app, w, m3) == 0);
        w->sec = LWAC_SEC_SAE;
        assert(lwac_beacon_rsnx(&app, w, m3) == 3 && memcmp(m3, "\xf4\x01\x20", 3) == 0);
        app.auth.profile = LWAC_PROF_UL20015;
        assert(lwac_beacon_rsnx(&app, w, m3) == 0);
        /* Its network deleted by the controller: nothing is left of the client, which may be back with another password */
        lwac_sta_network_gone(&app, 1, 4);
        assert(s->state == LWAC_STA_M1_SENT);
        lwac_sta_network_gone(&app, 1, 3);
        assert(s->state == LWAC_STA_FREE);
        test_add_peer(&app, sta, w->radio, w->wlan_id, 1);
        lwac_sta_network_gone(&app, 1, 4);
        assert(lwac_peer_find(&app, sta));
        lwac_sta_network_gone(&app, 1, 3);
        assert(!lwac_peer_find(&app, sta));
    }
    printf("PASS test_unleashed_20019\n");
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
    /* the hand-over, then the Change State */
    assert(sc.nb_ctrl_cnt == 3 && sc.nb_types[0] == LWAC_MSG_STORED && sc.nb_types[1] == LWAC_MSG_STORED && sc.nb_types[2] == LWAPP_MSG_CHG_ST_REQ); /* it asks for the plan first */
    sim_dec_ctrl(&app.nb.keys, sc.last_nb_ctrl, sc.last_nb_ctrl_len, &mtype, dec, &dlen);
    assert(mtype == LWAPP_MSG_CHG_ST_REQ);

    /* Another channel (element 8): the controller sends it itself, and the AP stays */
    {
        uint8_t was[48], is[48], which, rc0[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, 0 };
        size_t n = sizeof(was);
        memcpy(was, cfg_el, 30);
        was[30] = 8; lw_put_be16(was + 31, 15); memset(was + 33, 1, 15);
        memcpy(is, was, n);
        is[34] = 11;
        assert(lwac_cfg_only_live(was, n, is, n, app.cache.profile, &which) && !lwac_cfg_only_live(was, n, is, 30, app.cache.profile, &which));
        is[14 + 0x40 % 16] ^= 1; /* in SysInfo */
        assert(!lwac_cfg_only_live(was, n, is, n, app.cache.profile, &which));
        is[14 + 0x40 % 16] ^= 1;
        lwac_cache_set_cfg_resp(&app.cache, was, n);
        memcpy(app.sb.applied_cfg_hash, app.cache.cfg_resp_hash, 32);
        sc.sb_ctrl_cnt = sc.nb_ctrl_cnt = 0;
        plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_CFG_RESP, 9, is, n, pkt);
        lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
        assert(!sc.sb_ctrl_cnt && !app.sb.leaving && sc.last_nb_ctrl[6] == LWAPP_MSG_CHG_ST_REQ && memcmp(app.sb.applied_cfg_hash, app.cache.cfg_resp_hash, 32) != 0 && app.sb.owed == 2);
        /* It is done with the AP's answer to an update that has them, and not with another */
        plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_CFG_UPD_REQ, 21, is, 30, pkt);
        lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
        assert(!app.sb.owed_sent);
        plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_CFG_UPD_REQ, 22, is, n, pkt);
        lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
        assert(app.sb.owed == 2 && app.sb.owed_sent);
        plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_CFG_UPD_RSP, 22, rc0, 7, pkt);
        lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
        assert(!app.sb.owed && memcmp(app.sb.applied_cfg_hash, app.cache.cfg_resp_hash, 32) == 0);
        lwac_sb_leave_if_owed(&app, INT64_MAX);
        assert(!app.sb.leaving);
        /* A controller that sends none: the AP joins again */
        is[34] = 6;
        plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_CFG_RESP, 10, is, n, pkt);
        lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
        assert(app.sb.owed == 2 && !app.sb.leaving);
        lwac_sb_leave_if_owed(&app, app.sb.owed_by_ms - 1);
        assert(!app.sb.leaving);
        lwac_sb_leave_if_owed(&app, app.sb.owed_by_ms);
        assert(app.sb.leaving && !app.sb.owed);
        app.sb.leaving = 0;
        app.sb.applied_cfg_valid = 1;
        memcpy(app.sb.applied_cfg_hash, app.cache.cfg_resp_hash, 32);
    }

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
        plen = (int)strlen(t_drain(&app, &sc, 0, dec)); /* the network, its keys, and last those per VLAN */
        assert(plen > 1 && memcmp(dec, vk, sizeof(vk)) == 0);

        /* 8. A client keeps its association id until DEL_MOBILE removes it */
        test_add_peer(&app, online_mac, 0, 0, 7);
        assert(lwac_peer_find(&app, online_mac) && lwac_peer_find(&app, online_mac)->aid == 7);
        memset(del, 0, sizeof(del));
        del[0] = LWAPP_EL_DEL_MOBILE; lw_put_be16(del + 1, 7); memcpy(del + 4, online_mac, 6);
        lwac_sta_note_mobile(&app, del, sizeof(del));
        assert(!lwac_peer_find(&app, online_mac));
    }

    remove(app.cache_path);
    printf("PASS test_e2e_proxy_and_offline\n");
}

/* ---- 802.11r between APs, and the renewal of the group keys ---- */

#define G_MSGS 64
static struct lwac_app g;
static struct { uint8_t type, seq; size_t len; uint8_t m[1200]; } g_ctl[G_MSGS];
static struct { size_t len; uint8_t f[700]; } g_dat[G_MSGS];
static int g_nctl, g_ndat;

static int g_send(void *ctx, int is_data, const uint8_t *buf, size_t len)
{
    (void)ctx;
    if (is_data) {
        assert(g_ndat < G_MSGS && len <= sizeof(g_dat[0].f));
        memcpy(g_dat[g_ndat].f, buf, len);
        g_dat[g_ndat++].len = len;
    } else {
        assert(g_nctl < G_MSGS);
        g_ctl[g_nctl].seq = buf[7];
        sim_dec_ctrl(&g.sb.keys, buf, len, &g_ctl[g_nctl].type, g_ctl[g_nctl].m, &g_ctl[g_nctl].len);
        g_nctl++;
    }
    return 0;
}
static int g_nb(void *ctx, int is_data, const uint8_t *buf, size_t len) { (void)ctx; (void)is_data; (void)buf; (void)len; return 0; }
static void g_none(void) { g_nctl = g_ndat = 0; }

static void g_start(const char *pass, enum lwac_wlan_sec sec)
{
    static const uint8_t rsn[22] = { 48,20,1,0,0,0x0f,0xac,4,1,0,0,0x0f,0xac,4,1,0,0,0x0f,0xac,2,0,0 };
    int i;
    lwac_sta_clear(&g);
    lwac_auth_free(&g.auth);
    memset(&g, 0, sizeof(g));
    g_none();
    g.test_sb_send = g_send; g.test_nb_send = g_nb;
    g.sb.state = LWAC_ST_RUN; g.sb.keyed = 1;
    memset(g.sb.keys.mic_key, 0x22, 16);
    hex_to_bin("020000000100", g.sb.ac_mac, 6);
    g.auth.has_profile = 1; g.auth.profile = LWAC_PROF_ZD1051;
    for (i = 0; i < 2; i++) {
        struct lwac_wlan_auth *w = &g.auth.wlans[i];
        w->used = 1; w->radio = (uint8_t)i; w->wlan_id = 3; w->sec = sec; w->vlan = 1;
        hex_to_bin(i ? "020000000302" : "020000000301", w->bssid, 6);
        strcpy(w->ssid, "ft-vector-ssid"); w->ssid_len = 14;
        if (pass) { assert(lwac_wpa_pmk(pass, (const uint8_t *)w->ssid, 14, w->pmk) == 0); w->has_pmk = 1; }
        memcpy(w->rsn, rsn, 22); w->rsn_len = 22;
        w->has_gtk = 1; w->gtk_id = 1; memset(w->gtk, 0x80 + i, 16);
    }
}

static void g_ft_net(void)
{
    static const uint8_t mdid[2] = { 0xa1, 0xb2 };
    int i, j;
    for (i = 0; i < 2; i++) {
        struct lwac_wlan_auth *w = &g.auth.wlans[i];
        w->has_mdid = 1; memcpy(w->mdid, mdid, 2);
        w->rsn_len = (uint8_t)hex_to_bin("30180100000fac040100000fac040200000fac02000fac040000", w->rsn, sizeof(w->rsn));
        for (j = 0; j < 16; j++) w->gtk[j] = (uint8_t)(0x80 + j);
    }
}

/* A frame of sta on network i, up or down */
static void g_frame(int i, const uint8_t *sta, uint8_t fc, const uint8_t *body, size_t len, int down)
{
    const struct lwac_wlan_auth *w = &g.auth.wlans[i];
    uint8_t dg[800];
    assert(len + 30 <= sizeof(dg));
    memset(dg, 0, 30);
    dg[0] = (uint8_t)(i << 3);
    lw_put_be16(dg + 2, (uint16_t)(24 + len)); lw_put_be16(dg + 4, (uint16_t)((down ? 0 : 0x2000) | w->wlan_id));
    dg[6] = fc;
    memcpy(dg + (down ? 16 : 10), w->bssid, 6); memcpy(dg + (down ? 10 : 16), sta, 6); memcpy(dg + 22, w->bssid, 6);
    memcpy(dg + 30, body, len);
    if (!down) lwac_sb_handle_data(&g, dg, 30 + len);
}

static void g_eapol(int i, const uint8_t *sta, const uint8_t *e, size_t len, int down)
{
    uint8_t b[700] = { 0xaa,0xaa,0x03,0,0,0,0x88,0x8e };
    memcpy(b + 8, e, len);
    g_frame(i, sta, 0x08, b, 8 + len, down);
}

/* An EAPOL-Key message without a MIC, or with one */
static size_t g_key(uint8_t *m, uint16_t info, uint64_t replay, const uint8_t *nonce, const uint8_t *data, size_t dlen, enum lwac_akm akm, const uint8_t *kck)
{
    uint8_t mic[16];
    memset(m, 0, 99);
    m[0] = 1; m[1] = 3; lw_put_be16(m + 2, (uint16_t)(95 + dlen)); m[4] = 2;
    lw_put_be16(m + 5, info); lw_put_be16(m + 7, 16); lw_put_be64(m + 9, replay);
    if (nonce) memcpy(m + 17, nonce, 32);
    lw_put_be16(m + 97, (uint16_t)dlen);
    if (dlen) memcpy(m + 99, data, dlen);
    if (kck) { assert(lwac_wpa_eapol_mic(akm, kck, m, 99 + dlen, mic) == 0); memcpy(m + 81, mic, 16); }
    return 99 + dlen;
}

struct g_cl { uint8_t mac[6], kck[16], kek[16], tk[16]; };

/* A WPA2 sign-in here, start to end */
static void g_join(int i, struct g_cl *c)
{
    const struct lwac_wlan_auth *w = &g.auth.wlans[i];
    uint8_t b[64] = { 0x31, 4, 10, 0, 1, 2, 0x82, 0x84 }, m[256], sn[32];
    const uint8_t *e;
    size_t n;
    memcpy(b + 8, w->rsn, 22);
    memset(sn, 0x77, 32);
    g_frame(i, c->mac, 0, b, 30, 0);
    e = g_dat[g_ndat - 1].f + 38;
    assert(lw_be16(e + 5) == 0x008a);
    lwac_wpa_ptk(LWAC_AKM_PSK, w->pmk, w->bssid, c->mac, e + 17, sn, c->kck, c->kek, c->tk);
    n = g_key(m, 0x010a, lw_be64(e + 9), sn, w->rsn, 22, LWAC_AKM_PSK, c->kck);
    g_eapol(i, c->mac, m, n, 0);
    e = g_dat[g_ndat - 1].f + 38;
    assert(lw_be16(e + 5) == 0x13ca);
    n = g_key(m, 0x030a, lw_be64(e + 9), NULL, NULL, 0, LWAC_AKM_PSK, c->kck);
    g_eapol(i, c->mac, m, n, 0);
    assert(lwac_peer_find(&g, c->mac) && lwac_peer_find(&g, c->mac)->keyed);
}

/* The last group message for the client; it answers when asked to. Its key data is unwrapped into kd. */
static const uint8_t *g_group(int i, const struct g_cl *c, int answer, uint8_t kd[64])
{
    static uint8_t e[256];
    uint8_t mic[16], m[128];
    size_t n, len = 0;
    int k;
    for (k = 0; k < g_ndat; k++)
        if (memcmp(g_dat[k].f + 10, c->mac, 6) == 0 && lw_be16(g_dat[k].f + 38 + 5) == 0x1382) {
            len = g_dat[k].len - 38;
            memcpy(e, g_dat[k].f + 38, len);
        }
    if (!len) return NULL;
    assert(lwac_wpa_eapol_mic(LWAC_AKM_PSK, c->kck, e, len, mic) == 0 && memcmp(mic, e + 81, 16) == 0);
    if (kd) assert(aes_unwrap(c->kek, 16, (lw_be16(e + 97) - 8) / 8, e + 99, kd) == 0);
    if (answer) {
        n = g_key(m, 0x0302, lw_be64(e + 9), NULL, NULL, 0, LWAC_AKM_PSK, c->kck);
        g_eapol(i, c->mac, m, n, 0);
    }
    return e;
}

static void g_answer(uint8_t type, uint8_t seq, int refused)
{
    uint8_t el[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, (uint8_t)refused }, pkt[256];
    int n = sim_enc_ctrl(g.sb.sid, &g.sb.keys, (uint8_t)(type + 1), seq, el, 7, pkt);
    lwac_sb_handle_ctrl(&g, pkt, (size_t)n);
}

/* The AP takes everything that comes, from message *at on */
static void g_take(int *at) { for (; *at < g_nctl; (*at)++) g_answer(g_ctl[*at].type, g_ctl[*at].seq, 0); }

static size_t g_ft_auth(uint8_t *b, const char *r0name, const uint8_t *sn, const char *mde, const char *r0kh)
{
    size_t n = 0;
    lw_put_le16(b, 2); lw_put_le16(b + 2, 1); lw_put_le16(b + 4, 0); n = 6;
    n += (size_t)hex_to_bin("30260100000fac040100000fac040100000fac0400000100", b + n, 64);
    n += (size_t)hex_to_bin(r0name, b + n, 16);
    n += (size_t)hex_to_bin(mde, b + n, 8);
    memset(b + n, 0, 84); b[n] = 55; b[n + 1] = 90; memcpy(b + n + 52, sn, 32); n += 84;
    b[n++] = 3; b[n++] = 6; n += (size_t)hex_to_bin(r0kh, b + n, 6);
    return n;
}

static uint16_t g_status(void) { const uint8_t *f = g_dat[g_ndat - 1].f + 6; return lw_le16(f + ((f[0] >> 4) == 11 ? 28 : 26)); }

/* Vector A of ZoneDirectorFtVectors.cs: the client of another AP comes to this one */
static void test_ft_roam(void)
{
    static const char *name0 = "f7bbed62d9465ab58e7b8af20dcba896", *mde = "3603a1b200", *kh = "020000000100";
    static const uint8_t sta[6] = { 2, 0, 0, 0, 2, 1 };
    static const char *rsne = "30260100000fac040100000fac040100000fac0400000100e408131c7719c8888f5989e49eba91fa",
        *fte = "37620003832cbee871123124c77ded7731d756dc202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
               "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f03060200000001000106020000000100",
        *resp = "302a0100000fac040100000fac040200000fac02000fac0400000100e408131c7719c8888f5989e49eba91fa"
                "37870003809157fd75335c80adf01e20dd120a51202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f01060200000001000306020000000100"
                "022301001000000000000000" "00ca9c59eba61240b3db4256f653de737074747aa6afdd1ecc";
    uint8_t b[400], ra[400], sn[32], want[256], r1[32], n0[16], n1[16];
    const uint8_t *f, *p;
    struct lwac_ft_wait *k;
    size_t n, rn, wl;
    int j;
    for (j = 0; j < 32; j++) sn[j] = (uint8_t)j;
    g_start("ft-vector-passphrase", LWAC_SEC_PSK);
    n = g_ft_auth(b, name0, sn, mde, kh);
    g_frame(1, sta, 0xb0, b, n, 0);
    assert(g_status() == 1);                              /* no mobility domain */
    g_ft_net();

    /* The refusals of the Authentication */
    b[6 + 19] = 2; g_frame(1, sta, 0xb0, b, n, 0); assert(g_status() == 43); b[6 + 19] = 4;
    b[6 + 13] = 2; g_frame(1, sta, 0xb0, b, n, 0); assert(g_status() == 40); b[6 + 13] = 4;
    g_frame(1, sta, 0xb0, b, n - 1, 0); assert(g_status() == 40);
    n = g_ft_auth(b, name0, sn, "3603a1b300", kh); g_frame(1, sta, 0xb0, b, n, 0); assert(g_status() == 54);
    n = g_ft_auth(b, name0, sn, mde, "020000000101"); g_frame(1, sta, 0xb0, b, n, 0); assert(g_status() == 53);
    n = g_ft_auth(b, "00bbed62d9465ab58e7b8af20dcba896", sn, mde, kh); g_frame(1, sta, 0xb0, b, n, 0); assert(g_status() == 53);
    b[6 + 40 + 5 + 1] = 81; g_frame(1, sta, 0xb0, b, n, 0); assert(g_status() == 55);   /* an FT element without its nonces */
    for (j = 0; j < LWAC_FT_PENDING; j++) assert(!g.ft[j].used);

    /* Answered: PMKR0Name, the domain, both nonces, both key holders */
    n = g_ft_auth(b, name0, sn, mde, kh);
    g_none();
    g_frame(1, sta, 0xb0, b, n, 0);
    f = g_dat[0].f + 6;
    assert(g_ndat == 1 && g_nctl == 0 && f[0] == 0xb0 && lw_le16(f + 24) == 2 && lw_le16(f + 26) == 2 && g_status() == 0);
    hex_to_bin(name0, n0, 16);
    p = f + 30;
    assert(p[0] == 48 && p[1] == 42 && memcmp(p + 28, n0, 16) == 0);
    assert(p[44] == 54 && p[47] == 0xb2 && p[49] == 55 && p[50] == 98 && p[52] == 0 && memcmp(p + 49 + 52, sn, 32) == 0);
    k = &g.ft[0];
    assert(k->used && memcmp(k->anonce, p + 49 + 20, 32) == 0 && g_dat[0].len == 6 + 30 + 49 + 100);
    /* MAC retry with same SNonce returns identical ANonce; fresh SNonce rotates ANonce */
    {
        uint8_t first_anonce[32], sn2[32], b2[256];
        size_t n2;
        memcpy(first_anonce, k->anonce, 32);
        g_none();
        g_frame(1, sta, 0xb0, b, n, 0);
        assert(g_ndat == 1 && g_status() == 0 && memcmp(g_dat[0].f + 6 + 30 + 49 + 20, first_anonce, 32) == 0);
        memcpy(sn2, sn, 32); sn2[0] ^= 0xff;
        n2 = g_ft_auth(b2, name0, sn2, mde, kh);
        g_none();
        g_frame(1, sta, 0xb0, b2, n2, 0);
        assert(g_ndat == 1 && g_status() == 0 && memcmp(k->snonce, sn2, 32) == 0);
        assert(memcmp(k->anonce, first_anonce, 32) != 0);
        /* Restore original FT Auth for the vector's Reassociation check below */
        k->used = 0;
        g_none();
        g_frame(1, sta, 0xb0, b, n, 0);
        assert(g_ndat == 1 && g_status() == 0 && memcmp(k->snonce, sn, 32) == 0);
    }

    /* From here on with the vector's ANonce */
    for (j = 0; j < 32; j++) k->anonce[j] = (uint8_t)(0x20 + j);
    assert(lwac_ft_r1(k->xxkey, (const uint8_t *)"ft-vector-ssid", 14, g.auth.wlans[1].mdid, g.sb.ac_mac, 6, g.sb.ac_mac, sta, n0, r1, n1) == 0);
    check_hex("ft r1", r1, 32, "9f774ca84f583fe60136c82a2a234e0ab04665434278b939fdb0c72e6b10e6d3");
    lwac_ft_ptk_of_r1(r1, g.auth.wlans[1].bssid, sta, k->anonce, k->snonce, k->kck, k->kek, k->tk);
    check_hex("ft roam kck", k->kck, 16, "4862b17648a9738993a15bcb203070af");
    check_hex("ft roam tk", k->tk, 16, "77059e245afefa796414ce9e1fe5e11c");

    memset(ra, 0, 10); ra[0] = 0x31; ra[2] = 10; rn = 10;
    ra[rn++] = 1; ra[rn++] = 2; ra[rn++] = 0x82; ra[rn++] = 0x84;
    rn += (size_t)hex_to_bin(rsne, ra + rn, 64);
    rn += (size_t)hex_to_bin(mde, ra + rn, 8);
    rn += (size_t)hex_to_bin(fte, ra + rn, 128);
    g_frame(0, sta, 0x20, ra, rn, 0); assert(g_status() == 53);                               /* another BSS */
    ra[14 + 20] ^= 1; g_frame(1, sta, 0x20, ra, rn, 0); assert(g_status() == 55); ra[14 + 20] ^= 1; /* RSN capabilities under the MIC */
    ra[14 + 24] ^= 1; g_frame(1, sta, 0x20, ra, rn, 0); assert(g_status() == 53); ra[14 + 24] ^= 1; /* PMKR1Name */
    ra[14 + 40 + 2] ^= 1; g_frame(1, sta, 0x20, ra, rn, 0); assert(g_status() == 54); ra[14 + 40 + 2] ^= 1;
    ra[14 + 45 + 4] ^= 1; g_frame(1, sta, 0x20, ra, rn, 0); assert(g_status() == 55); ra[14 + 45 + 4] ^= 1; /* MIC */
    ra[14 + 45 + 20] ^= 1; g_frame(1, sta, 0x20, ra, rn, 0); assert(g_status() == 55); ra[14 + 45 + 20] ^= 1; /* ANonce */
    g.auth.wlans[1].pmf = 2; g_frame(1, sta, 0x20, ra, rn, 0); assert(g_status() == 31); g.auth.wlans[1].pmf = 0;
    assert(g_nctl == 0 && k->used);
    {   /* blocked meanwhile, and after five seconds */
        struct lwac_ft_wait keep = *k;
        g.auth.blocked_count = g.auth.mac_count = 1; memcpy(g.auth.macs[0], sta, 6);
        g_frame(1, sta, 0x20, ra, rn, 0); assert(g_status() == 1 && g_nctl == 0);
        g.auth.blocked_count = g.auth.mac_count = 0;
        *k = keep;
        k->until_ms = lwac_mono_ms();
        g_frame(1, sta, 0x20, ra, rn, 0); assert(g_status() == 53 && !k->used && g_nctl == 0);
        *k = keep;
    }

    /* Taken: Add Mobile with the vector's response, the key once the AP has the client, no EAPOL */
    g_none();
    g_frame(1, sta, 0x20, ra, rn, 0);
    assert(g_nctl == 1 && g_ndat == 0 && !k->used && g_ctl[0].type == LWAPP_MSG_MOB_REQ && g_ctl[0].m[0] == LWAPP_EL_ADD_MOBILE);
    wl = (size_t)hex_to_bin(resp, want, sizeof(want));
    assert(wl == 44 + 137 && memcmp(g_ctl[0].m + g_ctl[0].len - wl, want, wl) == 0);
    g_frame(1, sta, 0x20, ra, rn, 0);                     /* repeated */
    assert(g_nctl == 1 && g_ndat == 0);
    g_answer(LWAPP_MSG_MOB_REQ, g_ctl[0].seq, 0);
    assert(g_nctl == 2 && g_ctl[1].m[0] == LWAPP_EL_UPD_MOBILE);
    check_hex("ft key", g_ctl[1].m + 3 + 0x11, 16, "77059e245afefa796414ce9e1fe5e11c");
    g_answer(LWAPP_MSG_MOB_REQ, g_ctl[1].seq, 0);
    assert(g_nctl == 2 && g_ndat == 0 && g.stas[0].state == LWAC_STA_JOINED);
    assert(lwac_peer_find(&g, sta)->keyed && lwac_peer_find(&g, sta)->replay == 0 && lwac_peer_find(&g, sta)->radio == 1);

    /* On to the other radio of this AP: the network it leaves ends after it has its key there */
    g_none();
    g_frame(0, sta, 0xb0, b, n, 0);
    assert(g_status() == 0);
    k = &g.ft[0];
    {
        uint8_t *q = ra + 14 + 45, mic[16];
        memcpy(q + 20, k->anonce, 32);
        assert(lwac_ft_mic(k->kck, sta, g.auth.wlans[0].bssid, 5, ra + 14, 40, ra + 54, 5, q, 100, NULL, 0, mic) == 0);
        memcpy(q + 4, mic, 16);
    }
    g_none();
    g_frame(0, sta, 0x20, ra, rn, 0);
    j = 0; g_take(&j);
    assert(g_nctl == 3 && g_ctl[2].m[0] == LWAPP_EL_DEL_MOBILE && g_ctl[2].m[3] == 1 && lw_be16(g_ctl[2].m + 10 + 3 + 9) == 3);
    assert(lwac_peer_find(&g, sta)->radio == 0 && g.stas[0].state == LWAC_STA_JOINED);

    /* The AP refuses the client: nothing of it stays */
    g_frame(1, sta, 0xb0, b, n, 0);
    memcpy(ra + 14 + 45 + 20, g.ft[0].anonce, 32);
    assert(lwac_ft_mic(g.ft[0].kck, sta, g.auth.wlans[1].bssid, 5, ra + 14, 40, ra + 54, 5, ra + 59, 100, NULL, 0, ra + 59 + 4) == 0);
    g_none();
    g_frame(1, sta, 0x20, ra, rn, 0);
    g_answer(LWAPP_MSG_MOB_REQ, g_ctl[0].seq, 1);
    assert(g.stas[0].state == LWAC_STA_FREE && g_ctl[1].m[0] == LWAPP_EL_DEL_MOBILE);
    printf("PASS test_ft_roam\n");
}

/* Vector B: WPA3 with a key holder of 19 bytes, IGTK and RSNXE. And the moves of WPA3 and 802.1X within one AP. */
static void test_ft_own_keys(void)
{
    uint8_t rs[64], md[5], ft[256], xe[3], kck[16], kek[16], sta[6], bss[6], mic[16], b[400], sn[32], n0[16], r1[32], n1[16];
    static const uint8_t cl[6] = { 2, 0, 0, 0, 2, 9 };
    size_t rl, fl, n;
    int a, j;
    hex_to_bin("cd0ea4eeed2bb0add6c940fa3eeddbf5", kck, 16); hex_to_bin("b5ef3e819babea452d7b0be4d6034eb8", kek, 16);
    hex_to_bin("020000000202", sta, 6); hex_to_bin("020000000312", bss, 6); hex_to_bin("36033c4d00", md, 5); hex_to_bin("f40120", xe, 3);
    rl = (size_t)hex_to_bin("302a0100000fac040100000fac040100000fac09c0000100cdd2a260f584b942dceedf310fe1643c000fac06", rs, 64);
    fl = (size_t)hex_to_bin("376f0104000000000000000000000000000000007172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f90"
        "5152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f70031372306b682e766563746f722e6578616d706c6501060200000001aa", ft, 256);
    assert(lwac_ft_mic(kck, sta, bss, 5, rs, rl, md, 5, ft, fl, xe, 3, mic) == 0);
    check_hex("ft B request mic", mic, 16, "2999e56f95a3d7fb2d10a3a7c0feb971");
    rl = (size_t)hex_to_bin("302e0100000fac040100000fac040200000fac08000fac09c0000100cdd2a260f584b942dceedf310fe1643c000fac06", rs, 64);
    fl = (size_t)hex_to_bin("37b70003000000000000000000000000000000007172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f90"
        "5152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f7001060200000001aa031372306b682e766563746f722e6578616d706c65"
        "022301001000000000000000007132a179286fee605fabe9e890879f3ab4d7165dfdd838050421040000000000000010711790e66721940605482a33dd3d9ad3f6413cfd29671789", ft, 256);
    assert(lwac_ft_mic(kck, sta, bss, 6, rs, rl, md, 5, ft, fl, NULL, 0, mic) == 0);
    check_hex("ft B response mic", mic, 16, "deb984505960af674555477efd9fda1a");

    for (a = 0; a < 2; a++) {
        enum lwac_akm akm = a ? LWAC_AKM_FT_DOT1X : LWAC_AKM_FT_SAE;
        struct lwac_sta_entry *s = &g.stas[0];
        g_start(NULL, a ? LWAC_SEC_DOT1X : LWAC_SEC_SAE);
        g_ft_net();
        for (j = 0; j < 2; j++) {
            struct lwac_wlan_auth *w = &g.auth.wlans[j];
            w->pmf = a ? 0 : 2; w->has_igtk = 1; w->igtk_id = 4; memset(w->igtk, 0xb0, 16);
            w->rsn_len = 26; w->rsn[19] = a ? 1 : 8; w->rsn[23] = a ? 3 : 9;
            if (a) { w->vgtk = &t_vg[j]; w->vgtk_count = 1; w->vgtk[0].vlan = 30; w->vgtk[0].gtk_id = 2; memset(w->vgtk[0].gtk, 0x30, 16); }
        }
        memset(sn, 0x51, 32);
        for (j = 0; j < 32; j++) s->pmk[j] = (uint8_t)(0xa0 + j);
        assert(lwac_ft_r1(s->pmk, (const uint8_t *)"ft-vector-ssid", 14, g.auth.wlans[0].mdid, g.sb.ac_mac, 6, g.sb.ac_mac, cl, n0, r1, n1) == 0);
        n = g_ft_auth(b, "00", sn, "3603a1b200", "020000000100");
        /* put the real name and AKM in */
        memmove(b + 6 + 40, b + 6 + 25, n - 31); n += 15;
        memcpy(b + 6 + 24, n0, 16);
        b[6 + 19] = (uint8_t)akm; b[6 + 20] = a ? 0 : 0xc0;
        g_frame(1, cl, 0xb0, b, n, 0);
        assert(g_status() == 53);                         /* signed in at another AP: only that has its key */
        s->state = LWAC_STA_JOINED; memcpy(s->mac, cl, 6); memcpy(s->bssid, g.auth.wlans[0].bssid, 6);
        s->ft_akm = akm; s->ft_until_ms = lwac_mono_ms() + 60000; s->vlan = a ? 30 : 1; s->aid = 5; s->akm = a ? LWAC_AKM_FT_PSK : akm;
        s->ft_until_ms -= 60001;
        g_frame(1, cl, 0xb0, b, n, 0);
        assert(g_status() == 53);                         /* too old */
        s->ft_until_ms += 60001;
        g_frame(1, cl, 0xb0, b, n, 0);
        assert(g_status() == 0);
        {
            uint8_t ra[400] = { 0x31, 0, 10 };
            struct lwac_ft_wait *k = &g.ft[0];
            uint8_t *q = ra + 10 + 40 + 5;
            const uint8_t *m;
            memcpy(ra + 10, b + 6, 45); memcpy(ra + 10 + 24, k->r1_name, 16);
            memset(q, 0, 84); q[0] = 55; q[1] = 98; q[3] = 3;
            memcpy(q + 20, k->anonce, 32); memcpy(q + 52, sn, 32);
            q[84] = 1; q[85] = 6; memcpy(q + 86, g.sb.ac_mac, 6); q[92] = 3; q[93] = 6; memcpy(q + 94, g.sb.ac_mac, 6);
            assert(lwac_ft_mic(k->kck, cl, g.auth.wlans[1].bssid, 5, ra + 10, 40, ra + 50, 5, q, 100, NULL, 0, q + 4) == 0);
            memcpy(kek, k->kek, 16);
            g_none();
            g_frame(1, cl, 0x20, ra, 155, 0);
            assert(g_nctl == 1 && g_ndat == 0);
            n = a ? 137 : 172;
            m = g_ctl[0].m + g_ctl[0].len - n;
            assert(m[0] == 55 && m[1] == n - 2 && m[100] == 2 && m[102] == (a ? 2 : 1));
            assert(aes_unwrap(kek, 16, 2, m + 113, r1) == 0 && r1[0] == (a ? 0x30 : 0x80));
            if (!a) assert(m[137] == 4 && m[139] == 4 && aes_unwrap(kek, 16, 2, m + 148, r1) == 0 && r1[0] == 0xb0);
            j = 0; g_take(&j);
            assert(s->state == LWAC_STA_JOINED && s->ft_akm == akm && s->radio == 1);
            assert(lw_be16(g_ctl[1].m + 3 + 0x0b) == (a ? 30 : 1));
        }
        /* and once more, from there */
        g_frame(0, cl, 0xb0, b, 6 + 40 + 5 + 92, 0);
        assert(g_status() == 0);
        /* The client leaves: its key ends */
        g_frame(1, cl, 0xc0, (const uint8_t *)"\3\0", 2, 0);
        g_frame(0, cl, 0xb0, b, 6 + 40 + 5 + 92, 0);
        assert(g_status() == 53);
    }
    printf("PASS test_ft_own_keys\n");
}

/* The next stored record, off the ring */
static void g_refusal(const uint8_t *mac, int i, uint8_t why)
{
    uint8_t m[17 + 14];
    const struct lwac_wlan_auth *w = &g.auth.wlans[i];
    size_t j;
    assert(g.store.count == 1 && g.store.used == 13 + sizeof(m) && g.store.buf[(g.store.head + 12) % g.store.size] == 0xf1);
    for (j = 0; j < sizeof(m); j++) m[j] = g.store.buf[(g.store.head + 13 + j) % g.store.size];
    assert(m[0] == 0xf1 && lw_be16(m + 1) == 14 + 14 && memcmp(m + 3, mac, 6) == 0 && memcmp(m + 9, w->bssid, 6) == 0);
    assert(m[15] == i && m[16] == why && memcmp(m + 17, "ft-vector-ssid", 14) == 0);
    g.store.head = g.store.used = g.store.count = 0;
}

static void test_refusals(void)
{
    static const uint8_t a[6] = { 2, 0, 0, 0, 4, 1 }, b[6] = { 2, 0, 0, 0, 4, 2 };
    uint8_t as[64] = { 0x31, 4, 10, 0, 1, 2, 0x82, 0x84 }, m[256], sn[32], kck[16], kek[16], tk[16], other[32], sae[104];
    const uint8_t *e;
    size_t n;
    int i;
    FILE *fp;
    long size;

    /* A wrong passphrase: once in ten minutes, whatever it tries */
    g_start("the-right-one", LWAC_SEC_PSK);
    memcpy(as + 8, g.auth.wlans[1].rsn, 22);
    memset(sn, 7, 32); memset(other, 9, 32);
    for (i = 0; i < 3; i++) {
        if (i == 2) g.refused[0].at_ms -= 600000;
        g_none();
        g_frame(1, a, 0, as, 30, 0);
        e = g_dat[g_ndat - 1].f + 38;
        lwac_wpa_ptk(LWAC_AKM_PSK, other, g.auth.wlans[1].bssid, a, e + 17, sn, kck, kek, tk);
        n = g_key(m, 0x010a, lw_be64(e + 9), sn, g.auth.wlans[1].rsn, 22, LWAC_AKM_PSK, kck);
        g_eapol(1, a, m, n, 0);
        g_eapol(1, a, m, n, 0);
        if (i == 1) assert(g.store.count == 0);
        else g_refusal(a, 1, 1);
    }
    /* Not approved, then blocked: each its own */
    g.auth.wlans[1].approved_only = 1;
    g_frame(1, b, 0, as, 30, 0); assert(g_status() == 1); g_refusal(b, 1, 3);
    g.auth.blocked_count = g.auth.mac_count = 1; memcpy(g.auth.macs[0], b, 6);
    g_frame(1, b, 0, as, 30, 0); g_refusal(b, 1, 2);
    g_frame(1, b, 0, as, 30, 0); assert(g.store.count == 0);

    /* WPA3: a blocked client gets no answer, a wrong password does not confirm */
    g_start(NULL, LWAC_SEC_SAE);
    g.auth.blocked_count = g.auth.mac_count = 1; memcpy(g.auth.macs[0], b, 6);
    memset(sae, 0, sizeof(sae)); sae[0] = 3; sae[2] = 1; sae[6] = 19;
    g_frame(0, b, 0xb0, sae, sizeof(sae), 0); assert(g_ndat == 0); g_refusal(b, 0, 2);
    g.stas[0].state = LWAC_STA_SAE_COMMITTED; memcpy(g.stas[0].mac, a, 6); memcpy(g.stas[0].bssid, g.auth.wlans[0].bssid, 6);
    sae[2] = 2;
    g_frame(0, a, 0xb0, sae, 40, 0); assert(g_ndat == 0); g_refusal(a, 0, 1);

    /* A private password's own VLAN and speed go with the key, where the controller puts them (ZdMobileElements.BuildKey) */
    g_start(NULL, LWAC_SEC_DPSK);
    fp = fopen("/tmp/test_lwac_auth.conf", "w");
    fputs("sta_profile=zd1051\n\n[wlan]\nradio=1\nwlan_id=3\nbssid=020000000302\nssid_hex=6162\nakm=dpsk\nvlan=1\ndpsk=*:1:"
          "0101010101010101010101010101010101010101010101010101010101010101\ndpsk=*:30:0909090909090909090909090909090909090909090909090909090909090909:2000:5000\n", fp);
    fclose(fp);
    g.auth_path = "/tmp/test_lwac_auth.conf";
    memcpy(g.auth.wlans[1].rsn, as + 8, 22);
    {
        static struct lwac_auth_db db;
        assert(lwac_auth_load(&db, g.auth_path) == 0 && db.wlans[0].dpsk_count == 2);
        g.auth.wlans[1].dpsk = db.wlans[0].dpsk;
        g.auth.wlans[1].dpsk_count = 2;
    }
    remove("/tmp/test_lwac_auth.conf");
    g_frame(1, a, 0, as, 30, 0);
    e = g_dat[g_ndat - 1].f + 38;
    lwac_wpa_ptk(LWAC_AKM_PSK, other, g.auth.wlans[1].bssid, a, e + 17, sn, kck, kek, tk);
    n = g_key(m, 0x010a, lw_be64(e + 9), sn, g.auth.wlans[1].rsn, 22, LWAC_AKM_PSK, kck);
    g_eapol(1, a, m, n, 0);
    e = g_dat[g_ndat - 1].f + 38;
    n = g_key(m, 0x030a, lw_be64(e + 9), NULL, NULL, 0, LWAC_AKM_PSK, kck);
    g_eapol(1, a, m, n, 0);
    e = g_ctl[g_nctl - 1].m;
    assert(e[0] == LWAPP_EL_UPD_MOBILE && lw_be16(e + 3 + 0x09) == 0x0055 && lw_be16(e + 3 + 0x0b) == 30);
    assert(memcmp(e + 3 + 0x11, tk, 16) == 0 && lw_be32(e + 3 + 0x31) == 2000 && lw_be32(e + 3 + 0x35) == 5000);
    assert(g.store.count == 0);
    g.auth_path = NULL;

    /* The log: two files of 32 KB at most */
    remove("/tmp/test_lwac.log.1");
    assert(lwac_log_open("/tmp/test_lwac.log") == 0);
    if (!freopen("/dev/null", "w", stderr)) exit(1);
    for (i = 0; i < 3000; i++) lwac_log(2, "line %d of the test", i);
    for (i = 0; i < 2; i++) {
        fp = fopen(i ? "/tmp/test_lwac.log.1" : "/tmp/test_lwac.log", "r");
        assert(fp && fseek(fp, 0, SEEK_END) == 0);
        size = ftell(fp);
        assert(size > 0 && size < 33 * 1024 && (!i || size >= 32 * 1024));
        fclose(fp);
        remove(i ? "/tmp/test_lwac.log.1" : "/tmp/test_lwac.log");
    }
    printf("PASS test_refusals\n");
}

static uint8_t h_m[4096];
static size_t h_n;
static int h_msgs, h_type[8];
static int h_nb(void *ctx, int is_data, const uint8_t *buf, size_t len)
{
    uint8_t m[2048], type;
    size_t n;
    (void)ctx;
    if (is_data) return 0;
    sim_dec_ctrl(&g.nb.keys, buf, len, &type, m, &n);
    assert(h_msgs < 8 && h_n + n <= sizeof(h_m));
    h_type[h_msgs++] = type;
    if (type == LWAC_MSG_STORED) { memcpy(h_m + h_n, m, n); h_n += n; }
    return 0;
}

/* The controller is back and finds the AP as it left it: networks, clients, then the AP's Change State */
static void test_hand_over(void)
{
    static const uint8_t a[6] = { 2, 0, 0, 0, 5, 1 }, b[6] = { 2, 0, 0, 0, 5, 2 };
    uint8_t as[64] = { 0x31, 4, 10, 0, 1, 2, 0x82, 0x84 }, m[256], sn[32], kck[16], kek[16], tk[16], add[2][3 + 95], h[32], plain[32], other[32];
    const uint8_t *e;
    size_t n;
    int i;
    g_start("the-right-one", LWAC_SEC_PSK);
    g.nb.keyed = 1; memset(g.nb.keys.mic_key, 0x33, 16);
    g.test_nb_send = h_nb;
    h_n = 0; h_msgs = 0;
    /* Two Add WLANs that differ in their keys alone have one plain hash */
    for (i = 0; i < 2; i++) {
        memset(add[i], 0x5a, sizeof(add[i]));
        add[i][0] = LWAPP_EL_ADD_WLAN; lw_put_be16(add[i] + 1, 95);
        lw_put_be32(add[i] + 3 + 5, 4); lw_put_be32(add[i] + 3 + 54, 8);
        memset(add[i] + 3 + 9, 0x60 + i, 16); add[i][3 + 41] = (uint8_t)(1 + i);
        memset(add[i] + 3 + 58, 0x70 + i, 16); add[i][3 + 90] = (uint8_t)(4 + i);
    }
    lwac_hash_wlan(add[0], sizeof(add[0]), h, plain);
    lwac_hash_wlan(add[1], sizeof(add[1]), other, sn);
    assert(memcmp(h, other, 32) != 0 && memcmp(plain, sn, 32) == 0);
    add[1][3 + 94] ^= 1;
    lwac_hash_wlan(add[1], sizeof(add[1]), other, sn);
    assert(memcmp(plain, sn, 32) != 0);
    lwac_sb_commit_applied_wlan(&g.sb, 1, 3, h, plain);
    g.auth.wlans[1].gtk_id = 2;

    memcpy(as + 8, g.auth.wlans[1].rsn, 22);
    memset(sn, 7, 32);
    g_frame(1, a, 0, as, 30, 0);
    e = g_dat[g_ndat - 1].f + 38;
    lwac_wpa_ptk(LWAC_AKM_PSK, g.auth.wlans[1].pmk, g.auth.wlans[1].bssid, a, e + 17, sn, kck, kek, tk);
    n = g_key(m, 0x010a, lw_be64(e + 9), sn, g.auth.wlans[1].rsn, 22, LWAC_AKM_PSK, kck);
    g_eapol(1, a, m, n, 0);
    e = g_dat[g_ndat - 1].f + 38;
    n = g_key(m, 0x030a, lw_be64(e + 9), NULL, NULL, 0, LWAC_AKM_PSK, kck);
    g_eapol(1, a, m, n, 0);
    assert(lwac_peer_find(&g, a));
    lwac_peer_find(&g, a)->replay = 0x123456789aULL;
    (void)b;

    g.nb.online = 1;
    g.sb.chg_st_req_len = 4;
    g.store.hand_over = 1;
    lwac_store_change_state(&g);
    /* Offline-first: only networks are handed over; clients stay owned by lwac (count == 0) */
    assert(h_msgs == 2 && h_type[0] == LWAC_MSG_STORED && h_type[1] == LWAPP_MSG_CHG_ST_REQ && h_n == 3 + 69 + 3 + 3);
    e = h_m;
    assert(e[0] == 0xf2 && lw_be16(e + 1) == 69 && e[3] == 1 && lw_be16(e + 4) == 3 && memcmp(e + 6, plain, 32) == 0);
    assert(e[3 + 35] == 2 && memcmp(e + 3 + 36, g.auth.wlans[1].gtk, 16) == 0 && e[3 + 52] == 0);
    e += 3 + 69;
    assert(e[0] == 0xf4 && e[3] == 1 && lw_be16(e + 4) == 0);

    /* Once a return only */
    h_n = 0; h_msgs = 0;
    lwac_store_change_state(&g);
    assert(h_msgs == 1 && h_type[0] == LWAPP_MSG_CHG_ST_REQ);

    /* A network that is not in the settings yet is named without keys, and the others as before */
    lwac_sb_commit_applied_wlan(&g.sb, 0, 9, h, plain);
    h_n = 0; h_msgs = 0;
    g.store.hand_over = 1;
    lwac_store_change_state(&g);
    assert(h_msgs == 2 && h_type[0] == LWAC_MSG_STORED && h_n == 2 * (3 + 69) + 3 + 3);
    e = h_m[4] == 0 && h_m[5] == 9 ? h_m : h_m + 3 + 69;
    assert(e[0] == 0xf2 && e[3] == 0 && lw_be16(e + 4) == 9 && memcmp(e + 6, plain, 32) == 0 && e[3 + 35] == 0 && e[3 + 52] == 0);
    e = e == h_m ? h_m + 3 + 69 : h_m;
    assert(e[0] == 0xf2 && lw_be16(e + 4) == 3 && e[3 + 35] == 2);
    e = h_m + 2 * (3 + 69);
    assert(e[0] == 0xf4 && e[3] == 2 && lw_be16(e + 4) == 0);
    for (i = 0; i < LWAC_MAX_WLANS; i++)
        if (g.sb.applied_wlan_valid[i] && g.sb.applied_wlan_id[i] == 9) g.sb.applied_wlan_valid[i] = 0;

    /* While the AP changes its keys the Change State waits, and the hand-over has those it has then */
    h_n = 0; h_msgs = 0;
    g.store.hand_over = 1; g.rekey.step = 1;
    lwac_store_change_state(&g);
    lwac_store_tick(&g, lwac_mono_ms());
    assert(h_msgs == 0 && g.store.state_held);
    g.rekey.step = 0;
    g.auth.wlans[1].gtk_id = 1;
    lwac_store_tick(&g, lwac_mono_ms());
    assert(h_msgs == 2 && h_type[0] == LWAC_MSG_STORED && h_type[1] == LWAPP_MSG_CHG_ST_REQ && h_m[3 + 35] == 1 && !g.store.hand_by_ms);
    lwac_store_tick(&g, lwac_mono_ms());
    assert(h_msgs == 2);

    /* But not for ever: the networks are set up anew then */
    h_n = 0; h_msgs = 0;
    g.store.hand_over = 1; g.rekey.step = 1;
    lwac_store_change_state(&g);
    assert(h_msgs == 0);
    g.store.hand_by_ms = 1;
    lwac_store_tick(&g, lwac_mono_ms());
    assert(h_msgs == 1 && h_type[0] == LWAPP_MSG_CHG_ST_REQ);
    printf("PASS test_hand_over\n");
}

/* The controller's order: on 9.12.3 the GTK is the last key of a BSS */
static void test_replay_key_order(void)
{
    static const uint8_t cfg[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, 0 };
    int zd9, i;
    for (zd9 = 0; zd9 < 2; zd9++) {
        struct lwac_wlan_blob *wb = &g.cache.wlans[0];
        uint8_t kinds[2];
        int n = 0;
        g_start("the-right-one", LWAC_SEC_PSK);
        g.sb.ap_ver[0] = zd9 ? 9 : 10; g.sb.ap_ver[1] = zd9 ? 12 : 5; g.sb.ap_ver[2] = zd9 ? 3 : 1;
        assert(lwac_cache_set_cfg_resp(&g.cache, cfg, sizeof(cfg)) >= 0);
        wb->used = 1; wb->wlan_id = 3; wb->len = sizeof(cfg); memcpy(wb->data, cfg, sizeof(cfg));
        wb->have_gtk = 1; wb->gtk_id = 2; memset(wb->gtk, 0x11, 16);
        wb->have_igtk = 1; wb->igtk_id = 4; memset(wb->igtk, 0x22, 16);
        lwac_sb_replay_offline_config(&g);
        for (i = 0; g.replay && i < 9; i++) {
            uint8_t pkt[128];
            int plen = sim_enc_ctrl(g.sb.sid, &g.sb.keys, LWAPP_MSG_WLAN_RSP, g.replay_seq, cfg, 7, pkt);
            lwac_sb_handle_ctrl(&g, pkt, (size_t)plen);
        }
        for (i = 0; i < g_nctl; i++)
            if (g_ctl[i].m[0] == LWAPP_EL_UPD_WLAN) {
                const uint8_t *v = g_ctl[i].m + 3;
                assert(n < 2 && v[39] == (v[6] == 4 ? 2 : 4) && v[7] == (v[6] == 4 ? 0x11 : 0x22));
                kinds[n++] = v[6];
            }
        assert(n == 2 && kinds[0] == (zd9 ? 8 : 4) && kinds[1] == (zd9 ? 4 : 8));
        lwac_sta_clear(&g);
    }
    printf("PASS test_replay_key_order\n");
}

static void test_group_keys(void)
{
    struct g_cl c1 = { .mac = { 2, 0, 0, 0, 3, 1 } }, c2 = { .mac = { 2, 0, 0, 0, 3, 2 } }, c3 = { .mac = { 2, 0, 0, 0, 3, 3 } };
    const struct lwac_net *n0, *n1;
    uint8_t kd[64], old[16], old1[16], gtk[16], M[32], N[32], V[32], bs[6];
    int64_t t = 1000000;
    int at, j, form;

    /* The key per VLAN, from the controller's formula worked out in Python */
    for (j = 0; j < 32; j++) { M[j] = (uint8_t)j; N[j] = (uint8_t)(32 + j); V[j] = (uint8_t)(64 + j); }
    hex_to_bin("020000000301", bs, 6);
    lwac_vlan_gtk(M, N, V, bs, 1, gtk); check_hex("vlan gtk 1", gtk, 16, "b03a3edc16773e18eaa64fa4afaca7ba");
    lwac_vlan_gtk(M, N, V, bs, 95, gtk); check_hex("vlan gtk 95", gtk, 16, "e4103f958f06c5e90c36903f51d911fd");

    /* Two clients of the first network answer: they get the key before the AP does, which gets the second network's too */
    g_start("group-key-pass", LWAC_SEC_PSK);
    lwac_group_tick(&g, t);
    g_join(0, &c1); g_join(0, &c2);
    n0 = &g.nets[0]; n1 = &g.nets[1];
    memcpy(old, g.auth.wlans[0].gtk, 16); memcpy(old1, g.auth.wlans[1].gtk, 16);
    g_none();
    lwac_group_tick(&g, t + 8000000);
    assert(g_ndat == 0 && g_nctl == 0);                   /* not on this release */
    g.auth.group_rekey_s = 7200;
    lwac_group_tick(&g, t + 7199000);
    assert(g_ndat == 0 && n0->phase == LWAC_NET_IDLE);
    t += 7200000;
    lwac_group_tick(&g, t);
    assert(g_ndat == 2 && g_nctl == 0 && g_dat[0].f[7] == 0x02);
    assert(g_group(0, &c1, 1, kd) && kd[0] == 0xdd && kd[6] == 2 && memcmp(kd + 8, old, 16) != 0);
    memcpy(gtk, kd + 8, 16);
    lwac_group_tick(&g, t + 500);
    assert(g_nctl == 0 && g_ndat == 2);
    lwac_group_tick(&g, t + 1000);                        /* again to the one without an answer only */
    assert(g_ndat == 3 && memcmp(g_dat[2].f + 10, c2.mac, 6) == 0);
    g_group(0, &c2, 1, kd);
    assert(memcmp(kd + 8, gtk, 16) == 0);
    lwac_group_tick(&g, t + 1100); lwac_group_tick(&g, t + 1350);
    assert(g_nctl == 1 && g_ctl[0].type == LWAPP_MSG_WLAN_REQ && g_ctl[0].m[0] == LWAPP_EL_UPD_WLAN && lw_be32(g_ctl[0].m + 6) == 4);
    assert(memcmp(g_ctl[0].m + 10, gtk, 16) == 0 && g_ctl[0].m[3 + 39] == 2 && lw_be16(g_ctl[0].m + 4) == 3);
    assert(memcmp(g.auth.wlans[0].gtk, old, 16) == 0);    /* until the AP has it */
    g_answer(LWAPP_MSG_WLAN_REQ, g_ctl[0].seq, 0);
    assert(memcmp(g.auth.wlans[0].gtk, gtk, 16) == 0 && g.auth.wlans[0].gtk_id == 2 && n0->phase == LWAC_NET_IDLE);
    lwac_group_tick(&g, t + 1600);
    g_answer(LWAPP_MSG_WLAN_REQ, g_ctl[1].seq, 0);
    assert(g_nctl == 2 && memcmp(g.auth.wlans[1].gtk, old1, 16) != 0 && n1->phase == LWAC_NET_IDLE);
    lwac_group_tick(&g, t + 1800);
    assert(g_ndat == 3 && g_nctl == 2);

    /* One is silent, the other answers: the network changes, the silent one is asked again and then sent away */
    g_none();
    t += 7300000;
    lwac_group_tick(&g, t);
    g_group(0, &c1, 1, NULL);
    for (j = 1; j <= 5; j++) lwac_group_tick(&g, t + 1000 * j);
    at = 0; g_take(&at);
    for (; j <= 7; j++) { lwac_group_tick(&g, t + 1000 * j); g_take(&at); }
    assert(g.auth.wlans[0].gtk_id == 1);
    for (; j <= 14; j++) lwac_group_tick(&g, t + 1000 * j);
    assert(!lwac_peer_find(&g, c2.mac) && lwac_peer_find(&g, c1.mac)->have == n0->gen);
    assert(g_ctl[g_nctl - 1].m[0] == LWAPP_EL_DEL_MOBILE && lw_be16(g_ctl[g_nctl - 1].m + 10 + 3 + 9) == 16);
    assert(g_ndat == 1 + 4 + 4);

    /* Nobody answers: everything stays, and the next try is ten minutes later */
    g_none();
    t += 7400000;
    memcpy(old, g.auth.wlans[0].gtk, 16);
    for (j = 0; j < 8; j++) { lwac_group_tick(&g, t + 1000 * j); at = 0; g_take(&at); }
    assert(memcmp(g.auth.wlans[0].gtk, old, 16) == 0 && g_ndat == 4 && lwac_peer_find(&g, c1.mac));
    for (at = 0; at < g_nctl; at++) assert(g_ctl[at].m[3] == 1);  /* the other one has no clients */
    lwac_group_tick(&g, t + 590000);
    assert(g_ndat == 4);
    lwac_group_tick(&g, t + 606000);
    assert(g_ndat == 5);
    g_group(0, &c1, 1, kd);
    lwac_group_tick(&g, t + 606300); lwac_group_tick(&g, t + 606600);
    /* The AP refuses the key: the old one goes on */
    g_answer(LWAPP_MSG_WLAN_REQ, g_ctl[g_nctl - 1].seq, 1);
    assert(memcmp(g.auth.wlans[0].gtk, old, 16) == 0 && lwac_peer_find(&g, c1.mac)->have == n0->gen && n0->phase == LWAC_NET_IDLE);

    /* 10.1.2 and Unleashed 200.7: the frame says that it is encrypted. With PMF the IGTK goes with it, and first to the AP.
     * The keys per VLAN come alone in a Configure Update, or in a WLAN Configure with a second element after them. */
    for (form = 0; form < 2; form++) {
    static const uint8_t after[11] = { LWAPP_EL_VENDOR, 0, 8, 0x00, 0x16, 0x81, 0x68, 0x00, 0x03, 0x01, 0x00 };
    uint8_t vtype = form ? LWAPP_MSG_WLAN_REQ : LWAPP_MSG_CFG_UPD_REQ;
    size_t vlen = form ? 127 : 116;
    g_start("group-key-pass", LWAC_SEC_PSK);
    g.auth.profile = form ? LWAC_PROF_UL2007 : LWAC_PROF_ZD1012; g.auth.group_rekey_s = 60;
    g.auth.wlans[0].has_igtk = 1; g.auth.wlans[0].igtk_id = 5; g.auth.wlans[1].used = 0;
    /* its VLANs have keys that the AP makes itself */
    {
        struct lwac_vlan_keys *vk = &g.cache.vkeys[0];
        vk->used = 1; vk->wlan_id = 3; vk->msg_type = vtype; vk->len = (uint16_t)vlen;
        vk->data[0] = LWAPP_EL_VENDOR; lw_put_be16(vk->data + 1, 113); lw_put_be32(vk->data + 3, 0x00168168u); lw_put_be16(vk->data + 7, 0x17);
        lw_put_be16(vk->data + 10, 3); memcpy(vk->data + 12, M, 32); memcpy(vk->data + 44, N, 32); memcpy(vk->data + 76, V, 32);
        memcpy(vk->data + 108, g.auth.wlans[0].bssid, 6); vk->data[114] = 1; vk->data[115] = 1;
        memcpy(vk->data + 116, after, sizeof(after));
        g.auth.wlans[0].vgtk = t_vg; g.auth.wlans[0].vgtk_count = 1; g.auth.wlans[0].vgtk[0].vlan = 95;
    }
    lwac_group_sync(&g, t);
    check_hex("vlan gtk of the network", g.auth.wlans[0].vgtk[0].gtk, 16, "e4103f958f06c5e90c36903f51d911fd");
    g_join(0, &c1); g_join(0, &c2);
    lwac_peer_find(&g, c1.mac)->pmf = 1;
    lwac_peer_find(&g, c2.mac)->vlan = 95;
    g_none();
    lwac_group_tick(&g, t + 60000);
    assert(g_ndat == 2 && g_dat[0].f[7] == 0x42);
    g_group(0, &c1, 1, kd);
    assert(kd[6] == 2 && kd[24] == 0xdd && kd[25] == 0x1c && kd[30] == 4 && kd[54] == 0xdd);
    g_group(0, &c2, 1, kd);
    memcpy(gtk, kd + 8, 16);
    lwac_group_tick(&g, t + 60250); lwac_group_tick(&g, t + 60500);
    at = 0; g_take(&at);
    assert(g_nctl == 3 && lw_be32(g_ctl[0].m + 6) == 8 && g_ctl[0].m[42] == 4 && lw_be32(g_ctl[1].m + 6) == 4 && g_ctl[2].type == vtype);
    assert(g_ctl[2].len == vlen && (!form || memcmp(g_ctl[2].m + 116, after, sizeof(after)) == 0));
    assert(g_ctl[2].m[114] == 0x81 && g_ctl[2].m[115] == 2 && memcmp(g.auth.wlans[0].vgtk[0].gtk, gtk, 16) == 0 && g.auth.wlans[0].vgtk[0].gtk_id == 2);
    /* The settings are read again: what the AP has stays */
    memset(g.auth.wlans[0].vgtk[0].gtk, 0, 16);
    lwac_group_sync(&g, t + 61000);
    assert(memcmp(g.auth.wlans[0].vgtk[0].gtk, gtk, 16) == 0 && g.nets[0].cur.vk[114] == 0x81);
    /* The next number is another one again, and not the controller's */
    g_none();
    lwac_group_tick(&g, t + 125000);
    g_group(0, &c1, 1, NULL); g_group(0, &c2, 1, NULL);
    lwac_group_tick(&g, t + 125250); lwac_group_tick(&g, t + 125500);
    at = 0; g_take(&at);
    assert(g_nctl == 3 && g_ctl[2].m[114] == 0xc1);
    }

    /* An unkeyed peer keeps the old group key until the AP reports it left */
    g_start("group-key-pass", LWAC_SEC_PSK);
    g.auth.group_rekey_s = 60; g.nb.online = 1; g.auth.wlans[1].used = 0;
    t = lwac_mono_ms();
    lwac_group_tick(&g, t);
    g_join(0, &c1);
    test_add_peer(&g, c3.mac, 0, g.auth.wlans[0].wlan_id, 9);
    lwac_group_tick(&g, t + 70000);
    g_none();
    g.nb.online = 0;
    lwac_group_tick(&g, t + 70250);
    assert(g_ndat == 0 && g_nctl == 0 && g.nets[0].phase == LWAC_NET_IDLE && lwac_peer_find(&g, c3.mac));
    /* The AP says that this one left: then the others get the new key */
    {
        uint8_t rep[3 + 18 + 14] = { LWAPP_EL_VENDOR, 0, 32 };
        rep[13] = 2; rep[16] = 0x36; memcpy(rep + 23, c3.mac, 6); memcpy(rep + 29, g.auth.wlans[0].bssid, 6);
        lwac_sta_note_report(&g, rep, sizeof(rep));
        assert(lwac_peer_find(&g, c3.mac));               /* a late report of its last stay */
        lwac_peer_find(&g, c3.mac)->since_ms -= 3000;
        lwac_sta_note_report(&g, rep, sizeof(rep));
        assert(!lwac_peer_find(&g, c3.mac));
    }
    lwac_group_tick(&g, t + 671000);
    assert(g_ndat == 1);
    memcpy(old, g.auth.wlans[0].gtk, 16);
    assert(lw_be64(g_group(0, &c1, 1, kd) + 9) == 3);
    lwac_group_tick(&g, t + 671250); lwac_group_tick(&g, t + 671500);
    at = 0; g_take(&at);
    assert(g.auth.wlans[0].gtk_id == 2 && memcmp(g.auth.wlans[0].gtk, kd + 8, 16) == 0);

    /* Offline-first: group key catch-up and renewal run immediately even while nb.online == 1 */
    g.nb.online = 1;
    lwac_group_tick(&g, t + 672000);
    memcpy(g.auth.wlans[0].gtk, old, 16); g.auth.wlans[0].gtk_id = 1;
    g_none();
    lwac_group_tick(&g, t + 673000); lwac_group_tick(&g, t + 673250);
    assert(g_ndat == 1 && g_group(0, &c1, 1, kd) && kd[6] == 1 && memcmp(kd + 8, old, 16) == 0);
    lwac_group_tick(&g, t + 678000);
    assert(g_ndat == 1 && lwac_peer_find(&g, c1.mac)->have == g.nets[0].gen);

    /* Asking completes even while nb.online == 1 (and renewal starts while online) */
    lwac_group_tick(&g, t + 701000);
    lwac_group_tick(&g, t + 760000);
    assert(g.nets[0].phase == LWAC_NET_ASKING);
    lwac_group_tick(&g, t + 761000);
    assert(g.nets[0].phase == LWAC_NET_ASKING);
    for (at = t + 762000; at <= t + 766000; at += 1000)
        lwac_group_tick(&g, (int64_t)at);
    assert(g.nets[0].phase == LWAC_NET_IDLE);
    printf("PASS test_group_keys\n");
}

/* An AP in a mesh that starts without the controller: no radar channel until its driver listens */
static void test_radar(void)
{
    static const uint8_t rc0[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, 0 };
    static const uint8_t event[] = { LWAPP_EL_STATISTICS, 0, 4, 1, 0, 36, 0 };
    uint8_t m[3 + 43], *v = m + 6;
    FILE *fp;
    g_start(NULL, LWAC_SEC_OPEN);
    fp = fopen("/tmp/test_lwac_radar.conf", "w");
    fprintf(fp, "sta_profile=zd1051\nradar=8 1 24\nradar=8 31 0000000f\nradar=8 5\n");
    fclose(fp);
    assert(lwac_auth_load(&g.auth, "/tmp/test_lwac_radar.conf") == 0);
    assert(g.auth.radar_count == 2 && g.auth.radar[0].v[0] == 36 && g.auth.radar[1].off == 31 && g.auth.radar[1].len == 4);
    memset(m, 0, sizeof(m));
    m[0] = LWAPP_MSG_CFG_UPD_REQ; lw_put_be16(m + 1, 43);
    m[3] = LWAPP_EL_WLAN_RADIO; lw_put_be16(m + 4, 40);
    v[0] = 1; v[1] = 100; v[3] = 1; lw_put_be32(v + 31, 0xffff);
    g.replay_path = "/tmp/test_lwac_radar.replay";
    fp = fopen(g.replay_path, "wb"); fwrite(m, 1, sizeof(m), fp); fclose(fp);
    g.cache.profile = LWAC_PROF_ZD1051;
    g.channel[1] = 100;

    assert(lwac_replay_start(&g) == 0 && g.replay[7] == 36 && lw_be32(g.replay + 6 + 31) == 0xf);
    /* the 2.4 GHz radio's are not touched */
    v[0] = 0; lwac_radar_open(&g, m + 3, 43); assert(v[1] == 100); v[0] = 1;
    g.radar_open = 1;
    lwac_channel_note(&g, event, sizeof(event), 1000);
    assert(g.channel[1] == 100);
    assert(lwac_replay_answer(&g, LWAPP_MSG_CFG_UPD_REQ + 1, g.replay_seq, rc0, 7) == 1 && !g.replay);
    lwac_radar_said(&g, 0, 0, 50000);
    assert(!g.radar_heard && !g.replay);
    lwac_radar_said(&g, 0, 255, 60000);
    assert(g.radar_heard && !g.radar_open && g.replay && g.replay[7] == 100 && lw_be32(g.replay + 6 + 31) == 0xffff);
    assert(lwac_replay_answer(&g, LWAPP_MSG_CFG_UPD_REQ + 1, g.replay_seq, rc0, 7) == 1 && !g.replay);
    lwac_radar_said(&g, 255, 255, 120000);
    assert(!g.replay);
    /* The count went back: off the radar channels, for a while also when it says 255 again */
    lwac_radar_said(&g, 0, 255, 180000);
    assert(!g.radar_heard && g.radar_open && g.replay && g.replay[7] == 36);
    assert(lwac_replay_answer(&g, LWAPP_MSG_CFG_UPD_REQ + 1, g.replay_seq, rc0, 7) == 1);
    lwac_radar_said(&g, 255, 255, 190000);
    assert(!g.radar_heard && !g.replay);
    lwac_radar_said(&g, 255, 255, 780000);
    assert(g.radar_heard && g.replay && g.replay[7] == 100);
    lwac_replay_stop(&g);
    /* Offline-first: radar retry opens channels even while nb.online == 1 */
    g.nb.online = 1;
    g.sb.state = LWAC_ST_RUN;
    g.radar_heard = 1;
    g.radar_open = 1;
    lwac_radar_tick(&g, 790000);
    assert(!g.radar_open && g.replay && g.replay[7] == 100);
    lwac_replay_stop(&g);
    printf("PASS test_radar\n");
}

#define T0 1800000000u          /* the day the hours begin */

/* The AP answers what the program sends for its networks, until nothing more comes */
static int t_answers(void)
{
    static const uint8_t rc0[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, 0 };
    int n = 0;
    while (g.replay) {
        uint8_t type = (uint8_t)(g.replay[g.replay_at] + 1);
        assert(lwac_replay_answer(&g, type, g.replay_seq, rc0, 7) == 1);
        n++;
    }
    return n;
}

static size_t t_net_messages(uint8_t *f, uint8_t radio, uint16_t wid, int group)
{
    size_t n = 0;
    if (group) { f[0] = LWAC_FILE_NET; f[1] = 0; f[2] = 3; f[3] = radio; lw_put_be16(f + 4, wid); n = 6; }
    f[n] = LWAPP_MSG_CFG_UPD_REQ; lw_put_be16(f + n + 1, 7); memcpy(f + n + 3, "\x01\0\4\0\0\0\0", 7); n += 10;
    memset(f + n, 0, 65);
    f[n] = LWAPP_MSG_WLAN_REQ; lw_put_be16(f + n + 1, 62); f[n + 3] = LWAPP_EL_ADD_WLAN; lw_put_be16(f + n + 4, 59);
    f[n + 6] = radio; lw_put_be16(f + n + 9, wid);
    return n + 65;
}

static void t_times_conf(const char *path)
{
    FILE *fp = fopen(path, "w");
    fprintf(fp, "sta_profile=zd1051\nblocked=02:00:00:00:00:01\nmade=%u\nblocked=02:00:00:00:00:02\n"
        "times=1 %u-%u %u-%u\ntimes=2 %u-%u\ntimes=1 %u-%u\n"
        "refused_at=02:00:00:00:00:02:2\nrefused_at=02:00:00:00:00:03:1\n", T0, T0 + 3600, T0 + 7200, T0 + 90000, T0 + 93600,
        T0, T0 + 3600, T0 + 180000, T0 + 183600);
    fprintf(fp, "\n[wlan]\nradio=0\nwlan_id=3\nbssid=02:00:00:00:03:01\nssid_hex=6162\nakm=open\nvlan=1\n"
        "\n[wlan]\nradio=1\nwlan_id=4\nbssid=02:00:00:00:03:02\nssid_hex=6163\nakm=open\nvlan=1\noff_at=1\n"
        "\n[wlan]\nradio=1\nwlan_id=5\nbssid=02:00:00:00:03:05\nssid_hex=6164\nakm=open\nvlan=1\noff_at=2\nrest=1\n");
    fclose(fp);
}

/* Bedtime, pauses and schedules go on by the clock while the controller is away */
static void test_times(void)
{
    static const uint8_t one[6] = { 2, 0, 0, 0, 0, 1 }, two[6] = { 2, 0, 0, 0, 0, 2 }, three[6] = { 2, 0, 0, 0, 0, 3 }, four[6] = { 2, 0, 0, 0, 0, 4 };
    static const uint8_t del[17] = { LWAPP_EL_DEL_WLAN, 0, 3, 1, 0, 4, LWAPP_EL_VENDOR, 0, 8, 0x00, 0x16, 0x81, 0x68, 0x00, 0x03, 0x01, 0x00 };
    uint8_t as[8] = { 0x31, 4, 10, 0, 1, 2, 0x82, 0x84 }, file[300], h[32];
    struct lwac_auth_db *db = &g.auth;
    int64_t t = 5000000;
    size_t n;
    FILE *fp;
    int i, k;

    g_start(NULL, LWAC_SEC_OPEN);
    t_times_conf("/tmp/test_lwac_times.conf");
    g.auth_path = "/tmp/test_lwac_times.conf";
    g.rest_path = "/tmp/test_lwac.rest";
    n = t_net_messages(file, 1, 4, 1);
    n += t_net_messages(file + n, 1, 5, 1);
    fp = fopen(g.rest_path, "wb"); fwrite(file, 1, n, fp); fclose(fp);
    assert(lwac_sta_reload_auth(&g) == 0);
    assert(db->made == T0 && db->always_count == 1 && db->blocked_count == 2 && db->span_count == 4 && db->refused_at_count == 2);
    assert(db->wlans[1].off_at == 1 && !db->wlans[1].rest && db->wlans[2].off_at == 2 && db->wlans[2].rest);

    /* The clock is not set: the list the controller left, and no network changes */
    memset(h, 1, 32);
    lwac_sb_commit_applied_wlan(&g.sb, 0, 3, h, h);
    lwac_sb_commit_applied_wlan(&g.sb, 1, 4, h, h);
    for (i = 0; i < 2; i++) {
        lwac_times_tick(&g, t, i == 0 ? 0 : T0 - 1);
        assert(!g.replay && g_nctl == 0 && lwac_auth_blocked(db, one) && lwac_auth_blocked(db, two) && !lwac_auth_blocked(db, three));
    }

    /* Past the days that are known: refused is only who is refused always */
    db->now = T0 + 14 * 86400 - 1;
    assert(lwac_auth_blocked(db, one) && !lwac_auth_blocked(db, two));
    db->refused_at[0].mac[5] = 9; /* a pause of just before the controller was lost: its hours did not come */
    assert(lwac_auth_blocked(db, two));
    db->now = T0 + 14 * 86400;
    assert(lwac_auth_blocked(db, one) && !lwac_auth_blocked(db, two) && !lwac_auth_blocked(db, three));
    db->refused_at[0].mac[5] = 2;

    /* The first hour: two is refused, three is not, and joins. The third network is still off */
    lwac_times_tick(&g, t, T0 + 1800);
    assert(!g.replay && lwac_auth_blocked(db, one) && lwac_auth_blocked(db, two) && !lwac_auth_blocked(db, three));
    g_frame(1, three, 0, as, 8, 0);
    g_frame(1, four, 0, as, 8, 0);
    g_frame(0, three, 0, as, 0, 0);
    assert(lwac_peer_find(&g, three) && lwac_peer_find(&g, four));
    /* 1800 s later the hours change at the minute, not before */
    g_none();
    lwac_times_tick(&g, t + 59000, T0 + 1859);
    assert(g_nctl == 0);
    /* keys of an earlier network with the id of the third are left */
    g.cache.vkeys[0].used = g.cache.vkeys[1].used = 1; g.cache.vkeys[0].radio = g.cache.vkeys[1].radio = 1;
    g.cache.vkeys[0].wlan_id = 5; g.cache.vkeys[1].wlan_id = 6; db->wlans[2].has_igtk = 1;
    lwac_times_tick(&g, t + 1800000, T0 + 3600);
    /* three goes, the second network goes with four on it, the third comes */
    assert(!lwac_auth_blocked(db, two) && lwac_auth_blocked(db, three) && lwac_auth_blocked(db, one));
    assert(!lwac_peer_find(&g, three) && !lwac_peer_find(&g, four) && g_nctl == 3);
    assert(g_ctl[0].m[0] == LWAPP_EL_DEL_MOBILE && g_ctl[1].m[0] == LWAPP_EL_DEL_MOBILE);
    assert(memcmp(g_ctl[2].m, del, sizeof(del)) == 0);
    assert(g.replay && t_answers() == 3 && !lwac_replay_has_network(&g.sb, 1, 4) && lwac_replay_has_network(&g.sb, 1, 5) && lwac_replay_has_network(&g.sb, 0, 3));
    assert(!g.cache.vkeys[0].used && g.cache.vkeys[1].used && !db->wlans[2].has_igtk);
    memset(g.cache.vkeys, 0, 2 * sizeof(g.cache.vkeys[0]));
    assert(g.script_runs == 3);
    /* It is so now: nothing more to do. The refused client is told so */
    g_none();
    lwac_times_tick(&g, t + 1800100, T0 + 3600);
    lwac_times_tick(&g, t + 1860000, T0 + 3660);
    assert(!g.replay && g_nctl == 0);
    g.store.count = g.store.used = g.store.head = 0; memset(g.refused, 0, sizeof(g.refused));
    g_frame(0, three, 0, as, 8, 0);
    assert(g_status() == 1 && g.store.count == 1);

    /* The clock is put right, back and on again: what the hours say of that time, at once */
    g.script_runs = 0;
    lwac_times_tick(&g, t + 1861000, T0 + 60);
    assert(lwac_auth_blocked(db, two) && !lwac_auth_blocked(db, three) && g.replay && t_answers() == 3);
    assert(lwac_replay_has_network(&g.sb, 1, 4) && !lwac_replay_has_network(&g.sb, 1, 5));
    lwac_times_tick(&g, t + 1862000, T0 + 3601);
    assert(!lwac_auth_blocked(db, two) && lwac_auth_blocked(db, three) && g.replay && t_answers() == 3);
    assert(!lwac_replay_has_network(&g.sb, 1, 4) && lwac_replay_has_network(&g.sb, 1, 5));

    /* Offline-first: lwac_times_tick runs regardless of nb.online / nb.state */
    lwac_times_tick(&g, t + 1863000, T0 + 3602);
    g_none();
    g.nb.online = 1;
    g.nb.state = LWAC_ST_RUN;
    lwac_times_tick(&g, t + 5463000, T0 + 7202);
    assert(g.replay && t_answers() == 2 && lwac_replay_has_network(&g.sb, 1, 4) && lwac_replay_has_network(&g.sb, 1, 5));
    /* Back inside T0+3600..7200: wlan 4 goes off (1 DEL_WLAN) while wlan 5 stays on */
    lwac_times_tick(&g, t + 5523000, T0 + 3603);
    assert(g.replay && t_answers() == 1 && !lwac_replay_has_network(&g.sb, 1, 4) && lwac_replay_has_network(&g.sb, 1, 5));
    /* What it finds then is what is on the air: the first network and the third */
    g.nb.keyed = 1; memset(g.nb.keys.mic_key, 0x33, 16);
    g.test_nb_send = h_nb;
    h_n = 0; h_msgs = 0;
    lwac_hand_over(&g, t);
    assert(h_n >= 2 * (3 + 69) && h_m[0] == 0xf2 && h_m[3 + 69] == 0xf2);
    assert(h_m[3] == 0 && lw_be16(h_m + 4) == 3 && h_m[72 + 3] == 1 && lw_be16(h_m + 72 + 4) == 5);
    /* Gone again: at once */
    g.nb.online = 0; g.nb.state = LWAC_ST_IDLE;
    lwac_times_tick(&g, t + 5700000, T0 + 7439);
    assert(g.replay && t_answers() == 2 && lwac_replay_has_network(&g.sb, 1, 4));

    /* It restarts in the off hours: a network of the join that is off now stays off, one that rested comes */
    g.replay_path = "/tmp/test_lwac.replay";
    n = t_net_messages(file, 0, 3, 0);
    n += t_net_messages(file + n, 1, 4, 0);
    fp = fopen(g.replay_path, "wb"); fwrite(file, 1, n, fp); fclose(fp);
    memset(g.sb.applied_wlan_valid, 0, sizeof(g.sb.applied_wlan_valid));
    db->now = T0 + 3700;
    assert(lwac_replay_start(&g) == 0 && t_answers() == 3);
    assert(lwac_replay_has_network(&g.sb, 0, 3) && !lwac_replay_has_network(&g.sb, 1, 4));
    lwac_times_tick(&g, t + 5800000, T0 + 3700);
    assert(t_answers() == 2 && lwac_replay_has_network(&g.sb, 1, 5) && !lwac_replay_has_network(&g.sb, 1, 4));

    /* Without its messages, or with those of before a change: tried again after 1, 2, 3 ... minutes, and it comes once they are there */
    lwac_times_tick(&g, t + 5900000, T0 + 100);
    assert(t_answers() == 3 && !lwac_replay_has_network(&g.sb, 1, 5));
    remove(g.rest_path);
    for (i = 0; i < 5; i++) { lwac_times_tick(&g, t + 9400000 + i * 60000, T0 + 3600 + (uint32_t)i * 60); t_answers(); }
    assert(!lwac_replay_has_network(&g.sb, 1, 5) && db->wlans[2].opens == 3); /* at 0, 1 and 3 */
    n = 3 + 36;
    memset(file, 0, n); file[0] = LWAC_FILE_FOR; lw_put_be16(file + 1, 36);
    n += t_net_messages(file + n, 1, 4, 1);
    n += t_net_messages(file + n, 1, 5, 1);
    lw_put_be32(file + 35, (uint32_t)n - 39);
    fp = fopen(g.rest_path, "wb"); fwrite(file, 1, n, fp); fclose(fp);
    for (; i < 7; i++) { lwac_times_tick(&g, t + 9400000 + i * 60000, T0 + 3600 + (uint32_t)i * 60); assert(!g.replay); } /* for other settings */
    g.cache.plan.known = 1; memset(g.cache.plan.id, 0, 32);
    for (; i < 12; i++) { lwac_times_tick(&g, t + 9400000 + i * 60000, T0 + 3600 + (uint32_t)i * 60); t_answers(); }
    assert(lwac_replay_has_network(&g.sb, 1, 5) && db->wlans[2].opens == 0);
    g.cache.plan.known = 0;
    /* A Configure Update as differences from the one that comes first */
    {
        static const uint8_t like[] = { LWAC_FILE_FOR, 0, 36, [39] = LWAC_FILE_BASE, 0, 7, 1, 0, 4, 0, 0, 0, 0, LWAC_FILE_NET, 0, 3, 1, 0, 5,
            LWAC_FILE_LIKE, 0, 14, 0, 0, 0, 2, 0, 2, 5, 9, 0, 4, 0, 3, 0, 0 };
        static const uint8_t whole[] = { LWAPP_MSG_CFG_UPD_REQ, 0, 7, 1, 0, 5, 9, 0, 0, 0 };
        memcpy(file + 100, like, sizeof(like)); lw_put_be32(file + 135, sizeof(like) - 39);
        for (k = 0; k < 2; k++) {
            if (k) file[100 + sizeof(like) - 4] = 5; /* more than there is */
            fp = fopen(g.rest_path, "wb"); fwrite(file + 100, 1, sizeof(like), fp); fclose(fp);
            g.cache.plan.known = 1; memset(g.cache.plan.id, 0, 32);
            lwac_sb_forget_applied_wlan(&g.sb, 1, 5); db->wlans[2].open_ms = 0;
            i++;
            lwac_times_tick(&g, t + 9400000 + i * 60000, T0 + 3600 + (uint32_t)i * 60);
            assert(k ? !g.replay : g.replay && g.replay_len == sizeof(whole) && memcmp(g.replay, whole, sizeof(whole)) == 0);
            t_answers();
        }
        g.cache.plan.known = 0;
    }
    /* A file that ends early is not used */
    fp = fopen(g.rest_path, "wb"); fwrite(file, 1, n - 1, fp); fclose(fp);
    lwac_sb_forget_applied_wlan(&g.sb, 1, 5);
    i++;
    db->wlans[2].opens = 0;
    db->wlans[2].open_ms = 0;
    lwac_times_tick(&g, t + 9400000 + i * 60000, T0 + 3600 + (uint32_t)i * 60);
    assert(!g.replay);
    /* A network this program took off itself comes from what it keeps of it */
    {
        static uint8_t add[62];
        add[0] = LWAPP_EL_ADD_WLAN; lw_put_be16(add + 1, 59); add[3] = 1; lw_put_be16(add + 6, 5);
        lwac_cache_upsert_wlan(&g.cache, 1, 5, add, sizeof(add), NULL, NULL);
        i++;
        lwac_times_tick(&g, t + 9400000 + i * 60000, T0 + 3600 + (uint32_t)i * 60);
        assert(g.replay && t_answers() >= 1 && lwac_replay_has_network(&g.sb, 1, 5));
    }
    remove("/tmp/test_lwac.replay");
    remove("/tmp/test_lwac_times.conf");
    g.auth_path = g.rest_path = g.replay_path = NULL;
    printf("PASS test_times\n");
}

/* 500 private passwords and the network's own on both radios, and a VLAN for each */
static void test_many_passwords(void)
{
    static struct lwac_auth_db db;
    FILE *fp = fopen("/tmp/test_lwac_many.conf", "w");
    int i, r;
    fputs("sta_profile=zd1051\n", fp);
    for (r = 0; r < 2; r++) {
        fprintf(fp, "\n[wlan]\nradio=%d\nwlan_id=3\nbssid=02:00:00:00:03:0%d\nssid_hex=6162\nakm=dpsk\nvlan=1\n", r, r + 1);
        for (i = 0; i < 501; i++) fprintf(fp, "dpsk=*:%d:%064x:%d:0\n", i + 1, r * 1000 + i, i);
        for (i = 0; i < 501; i++) fprintf(fp, "vgtk=%d:1:%032x\n", i + 1, r * 1000 + i);
    }
    fclose(fp);
    for (i = 0; i < 2; i++) { /* again on a reload */
        assert(lwac_auth_load(&db, "/tmp/test_lwac_many.conf") == 0 && db.dpsk_total == 1002 && db.vgtk_total == 1002);
        for (r = 0; r < 2; r++) {
            const struct lwac_wlan_auth *w = &db.wlans[r];
            assert(w->dpsk_count == 501 && w->vgtk_count == 501);
            assert(w->dpsk[500].vlan == 501 && w->dpsk[500].up_kbps == 500 && lw_be32(w->dpsk[500].pmk + 28) == (uint32_t)(r * 1000 + 500));
            assert(w->dpsk[0].vlan == 1 && lw_be32(w->dpsk[0].pmk + 28) == (uint32_t)(r * 1000) && lw_be32(w->vgtk[500].gtk + 12) == (uint32_t)(r * 1000 + 500));
        }
    }
    printf("  the settings: %zu B, and %zu B for 1002 passwords and VLANs\n", sizeof(db), 1002 * (sizeof(*db.dpsk) + sizeof(*db.vgtk)));
    lwac_auth_free(&db);
    remove("/tmp/test_lwac_many.conf");
    printf("PASS test_many_passwords\n");
}

static void test_offline_first_online(void)
{
    static const uint8_t rc0[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, 0 };
    static const uint8_t sta[6] = { 0xaa, 0xbb, 0xcc, 0x01, 0x02, 0x03 };
    struct lwac_app app;
    struct sim_ctx sc;
    struct lwac_wlan_auth *w;
    uint8_t assoc[64], dg[512], pkt[256], m[256], sn[32], kck[16], kek[16], tk[16];
    uint8_t mtype, dec[256];
    size_t dlen, n;
    int plen;

    memset(&app, 0, sizeof(app));
    memset(&sc, 0, sizeof(sc));
    app.test_sb_send = sim_sb_send;
    app.test_nb_send = sim_nb_send;
    app.test_ctx = &sc;
    app.sb.keyed = app.nb.keyed = app.nb.enabled = app.nb.online = 1;
    app.sb.state = app.nb.state = LWAC_ST_RUN;
    memset(app.sb.keys.mic_key, 0x11, 16);
    memset(app.nb.keys.mic_key, 0x22, 16);
    app.sb.ac_mac[0] = 0x02; app.sb.ac_mac[5] = 0x01;
    w = &app.auth.wlans[0];
    w->used = 1; w->radio = 0; w->wlan_id = 3; w->vlan = 1; w->sec = LWAC_SEC_PSK;
    w->bssid[0] = 0xc8; w->bssid[5] = 0x08;
    w->ssid_len = 4; memcpy(w->ssid, "test", 4);
    w->has_pmk = 1; memset(w->pmk, 0x42, 32);
    w->has_gtk = 1; w->gtk_id = 1; memset(w->gtk, 0x55, 16);
    w->rsn_len = (uint8_t)hex_to_bin("30180100000fac040100000fac040200000fac02000fac040000", w->rsn, sizeof(w->rsn));

    /* 1. Online WPA2 sign-in handled locally: nothing forwarded to nb_data, MOB_REQ sent, MOB_RSP swallowed */
    memset(assoc, 0, sizeof(assoc));
    assoc[0] = 0x31; assoc[1] = 0x04; assoc[2] = 10;
    assoc[4] = 1; assoc[5] = 2; assoc[6] = 0x82; assoc[7] = 0x84;
    memcpy(assoc + 8, w->rsn, w->rsn_len);
    memset(dg, 0, 30);
    lw_put_be16(dg + 2, (uint16_t)(24 + 8 + w->rsn_len)); lw_put_be16(dg + 4, 0x2000 | w->wlan_id);
    dg[6] = 0x00;
    memcpy(dg + 10, w->bssid, 6); memcpy(dg + 16, sta, 6); memcpy(dg + 22, w->bssid, 6);
    memcpy(dg + 30, assoc, 8 + w->rsn_len);
    lwac_sb_handle_data(&app, dg, 30 + 8 + w->rsn_len);
    assert(sc.nb_data_cnt == 0);
    assert(sc.sb_ctrl_cnt == 1 && sc.sb_data_cnt == 1); /* ADD_MOBILE + EAPOL M1 */
    sim_dec_ctrl(&app.sb.keys, sc.last_sb_ctrl, sc.last_sb_ctrl_len, &mtype, dec, &dlen);
    assert(mtype == LWAPP_MSG_MOB_REQ && dec[0] == LWAPP_EL_ADD_MOBILE);
    /* Matching MOB_RSP from AP is swallowed (not forwarded to nb_ctrl) */
    sc.nb_ctrl_cnt = 0;
    plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_MOB_RSP, sc.last_sb_ctrl[7], rc0, 7, pkt);
    lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
    assert(sc.nb_ctrl_cnt == 0);

    /* Finish 4-way handshake while online */
    memset(sn, 0x77, 32);
    {
        uint8_t *e1 = sc.last_sb_data + 38;
        uint8_t b[256] = { 0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0x8e };
        lwac_wpa_ptk(LWAC_AKM_PSK, w->pmk, w->bssid, sta, e1 + 17, sn, kck, kek, tk);
        n = g_key(m, 0x010a, lw_be64(e1 + 9), sn, w->rsn, w->rsn_len, LWAC_AKM_PSK, kck);
        memcpy(b + 8, m, n);
        memset(dg, 0, 30);
        lw_put_be16(dg + 2, (uint16_t)(24 + 8 + n)); lw_put_be16(dg + 4, 0x2000 | w->wlan_id);
        dg[6] = 0x08;
        memcpy(dg + 10, w->bssid, 6); memcpy(dg + 16, sta, 6); memcpy(dg + 22, w->bssid, 6);
        memcpy(dg + 30, b, 8 + n);
        lwac_sb_handle_data(&app, dg, 30 + 8 + n);
        assert(sc.nb_data_cnt == 0 && sc.sb_data_cnt == 2); /* M3 */
        e1 = sc.last_sb_data + 38;
        n = g_key(m, 0x030a, lw_be64(e1 + 9), NULL, NULL, 0, LWAC_AKM_PSK, kck);
        memcpy(b + 8, m, n);
        lw_put_be16(dg + 2, (uint16_t)(24 + 8 + n));
        memcpy(dg + 30, b, 8 + n);
        lwac_sb_handle_data(&app, dg, 30 + 8 + n);
        assert(sc.nb_data_cnt == 0 && lwac_peer_find(&app, sta) != NULL);
    }

    /* 2. Controller-originated MOB_REQ has its MOB_RSP forwarded upstream (even if seq matches an earlier ours) */
    {
        uint8_t dummy[7] = { LWAPP_EL_RESULT, 0, 4, 0, 0, 0, 0 };
        uint8_t cseq = app.sb.out_seq; /* mark bit as ours first to prove nb clears it */
        app.sb.mob_ours[cseq >> 5] |= 1u << (cseq & 31);
        plen = sim_enc_ctrl(app.nb.sid, &app.nb.keys, LWAPP_MSG_MOB_REQ, cseq, dummy, 7, pkt);
        lwac_nb_handle_ctrl(&app, pkt, (size_t)plen);
        sc.nb_ctrl_cnt = 0;
        plen = sim_enc_ctrl(app.sb.sid, &app.sb.keys, LWAPP_MSG_MOB_RSP, cseq, rc0, 7, pkt);
        lwac_sb_handle_ctrl(&app, pkt, (size_t)plen);
        assert(sc.nb_ctrl_cnt == 1);
    }

    /* 3. Newly blocked client is kicked by lwac_sta_send_away while nb.online == 1 */
    app.auth.blocked_count = app.auth.mac_count = 1;
    memcpy(app.auth.macs[0], sta, 6);
    sc.sb_ctrl_cnt = 0;
    assert(lwac_sta_send_away(&app, NULL) == 1);
    assert(lwac_peer_find(&app, sta) == NULL && sc.sb_ctrl_cnt == 1);
    sim_dec_ctrl(&app.sb.keys, sc.last_sb_ctrl, sc.last_sb_ctrl_len, &mtype, dec, &dlen);
    assert(mtype == LWAPP_MSG_MOB_REQ && dec[0] == LWAPP_EL_DEL_MOBILE);
    printf("PASS test_offline_first_online\n");
}

struct ft_cap {
    int count;
    uint32_t dst[8];
    size_t len[8];
    uint8_t pkt[8][256];
};

static void ft_cap_send(void *ctx, uint32_t dst_ip_n, const uint8_t *buf, size_t len)
{
    struct ft_cap *c = ctx;
    if (c->count < 8 && len <= sizeof(c->pkt[0])) {
        c->dst[c->count] = dst_ip_n;
        c->len[c->count] = len;
        memcpy(c->pkt[c->count], buf, len);
        c->count++;
    }
}

static void test_sae_repeat(void)
{
    static const uint8_t sta[6] = { 0xaa, 0xbb, 0xcc, 0x10, 0x20, 0x30 };
    uint8_t pwe[64], rs[32], mk[32], cs[32], ce[64], commit[6 + 2 + 96], first_reply[128];
    size_t first_len = 0;

    g_start("sae-repeat-pass", LWAC_SEC_SAE);
    g.auth.wlans[0].pmf = 2;
    strcpy(g.auth.wlans[0].pass, "sae-repeat-pass");
    g.auth.wlans[0].pass_len = 15;
    assert(lwac_sae_hunt_and_peck(g.auth.wlans[0].bssid, sta, (const uint8_t *)"sae-repeat-pass", 15, pwe) == 0);
    assert(lwac_sae_rand_scalar(rs) == 0 && lwac_sae_rand_scalar(mk) == 0);
    assert(lwac_sae_commit(pwe, rs, mk, cs, ce) == 0);
    lw_put_le16(commit, 3); lw_put_le16(commit + 2, 1); lw_put_le16(commit + 4, 0); lw_put_le16(commit + 6, 19);
    memcpy(commit + 8, cs, 32); memcpy(commit + 40, ce, 64);

    g_none();
    g_frame(0, sta, 0xb0, commit, sizeof(commit), 0);
    assert(g_ndat == 1 && g_dat[0].len >= 30 + 104);
    first_len = g_dat[0].len - 30;
    memcpy(first_reply, g_dat[0].f + 30, first_len);

    /* Duplicate SAE commit receives the exact same scalar+element answer */
    g_none();
    g_frame(0, sta, 0xb0, commit, sizeof(commit), 0);
    assert(g_ndat == 1 && g_dat[0].len - 30 == first_len);
    assert(memcmp(g_dat[0].f + 30, first_reply, first_len) == 0);
    assert(g.stas[0].state == LWAC_STA_SAE_COMMITTED);
    printf("PASS test_sae_repeat\n");
}

static void test_ft_peer_sync(void)
{
    static const uint8_t cl[6] = { 0x02, 0x00, 0x00, 0xaa, 0xbb, 0x55 };
    static const uint8_t sec[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    struct lwac_app ap1, ap2;
    struct sim_ctx s1, s2;
    struct ft_cap c1, c2;
    uint32_t ip1 = htonl(0x0ade0175u), ip2 = htonl(0x0ade01a4u), ip_bad = htonl(0x0ade01f0u);
    uint8_t n0[16], r1[32], n1[16], sn[32], b[256], dg[256];
    size_t n;
    int a, j;
    int64_t now = lwac_mono_ms();

    for (a = 0; a < 2; a++) {
        enum lwac_akm akm = a ? LWAC_AKM_FT_DOT1X : LWAC_AKM_FT_SAE;
        struct lwac_app *aps[2] = { &ap1, &ap2 };
        struct sim_ctx *scs[2] = { &s1, &s2 };
        struct ft_cap *caps[2] = { &c1, &c2 };
        uint32_t peers[2] = { ip2, ip1 };
        int k;

        memset(&ap1, 0, sizeof(ap1)); memset(&ap2, 0, sizeof(ap2));
        memset(&s1, 0, sizeof(s1)); memset(&s2, 0, sizeof(s2));
        memset(&c1, 0, sizeof(c1)); memset(&c2, 0, sizeof(c2));
        for (k = 0; k < 2; k++) {
            struct lwac_wlan_auth *w = &aps[k]->auth.wlans[0];
            aps[k]->ft_fd = -1;
            aps[k]->test_sb_send = sim_sb_send;
            aps[k]->test_ft_send = ft_cap_send;
            aps[k]->test_ctx = scs[k];
            aps[k]->sb.state = LWAC_ST_RUN; aps[k]->sb.keyed = 1;
            memset(aps[k]->sb.keys.mic_key, 0x11 + k, 16);
            aps[k]->sb.ac_mac[0] = 0x02; aps[k]->sb.ac_mac[4] = 0x01; aps[k]->sb.ac_mac[5] = 0x00;
            aps[k]->auth.has_ft_secret = 1; memcpy(aps[k]->auth.ft_secret, sec, 16);
            aps[k]->auth.ft_peer_count = 1; aps[k]->auth.ft_peers[0] = peers[k];
            w->used = 1; w->radio = 0; w->wlan_id = 3; w->vlan = a ? 30 : 1;
            w->sec = a ? LWAC_SEC_DOT1X : LWAC_SEC_SAE;
            w->bssid[0] = 0xc8; w->bssid[4] = (uint8_t)(k + 1); w->bssid[5] = 0x08;
            w->ssid_len = 14; memcpy(w->ssid, "ft-vector-ssid", 14);
            w->has_mdid = 1; w->mdid[0] = 0xa1; w->mdid[1] = 0xb2;
            w->has_gtk = 1; w->gtk_id = 1; memset(w->gtk, 0x80, 16);
            w->pmf = a ? 0 : 2; w->has_igtk = 1; w->igtk_id = 4; memset(w->igtk, 0xb0, 16);
            w->rsn_len = (uint8_t)hex_to_bin("30180100000fac040100000fac040200000fac00000fac000000", w->rsn, sizeof(w->rsn));
            w->rsn[19] = a ? 1 : 8; w->rsn[23] = a ? 3 : 9;
            if (!a) w->rsn[24] = 0xc0;
        }
        /* Switch test_ctx for ft_cap separately via wrapper fields */
        ap1.test_ft_send = NULL; ap2.test_ft_send = NULL;
        (void)caps;

        /* Client joined on AP1 */
        {
            struct lwac_sta_entry *st = &ap1.stas[0];
            st->state = LWAC_STA_JOINED;
            memcpy(st->mac, cl, 6); memcpy(st->bssid, ap1.auth.wlans[0].bssid, 6);
            st->radio = 0; st->wlan_id = 3; st->aid = 7; st->vlan = a ? 30 : 1;
            st->akm = a ? LWAC_AKM_FT_PSK : akm;
            st->ft_akm = akm; st->ft_until_ms = now + 60000;
            for (j = 0; j < 32; j++) st->pmk[j] = (uint8_t)(0xa0 + j);
            /* Put peer entry on AP1 so FT_MSG_LEFT triggers DeleteMobile */
            ap1.peers[0].used = 1; ap1.peers[0].radio = 0; ap1.peers[0].wlan_id = 3;
            ap1.peers[0].aid = 7; ap1.peers[0].since_ms = now - 1000;
            memcpy(ap1.peers[0].mac, cl, 6);
            ap1.peer_top = 1;
        }
        /* Capture encrypted FT_MSG_KEY directly using ft_cap */
        {
            struct lwac_app tmp = ap1;
            tmp.test_ft_send = ft_cap_send; tmp.test_ctx = &c1;
            lwac_ft_peer_push_key(&tmp, &ap1.auth.wlans[0], &ap1.stas[0], now);
            assert(c1.count == 1 && c1.dst[0] == ip2);
            /* Reject unauthorized source IP, tampered ciphertext, and self-reflection */
            lwac_ft_peer_ingest(&ap2, ip_bad, c1.pkt[0], c1.len[0], now);
            assert(lwac_ft_cache_find(&ap2, &ap2.auth.wlans[0], cl, akm, now) == NULL);
            c1.pkt[0][c1.len[0] - 1] ^= 1;
            lwac_ft_peer_ingest(&ap2, ip1, c1.pkt[0], c1.len[0], now);
            assert(lwac_ft_cache_find(&ap2, &ap2.auth.wlans[0], cl, akm, now) == NULL);
            c1.pkt[0][c1.len[0] - 1] ^= 1;
            lwac_ft_peer_ingest(&ap1, ip2, c1.pkt[0], c1.len[0], now); /* reflection (allowed src IP, own MAC) */
            assert(lwac_ft_cache_find(&ap1, &ap1.auth.wlans[0], cl, akm, now) == NULL);
            /* Valid packet populates AP2 ft_cache */
            lwac_ft_peer_ingest(&ap2, ip1, c1.pkt[0], c1.len[0], now);
            assert(lwac_ft_cache_find(&ap2, &ap2.auth.wlans[0], cl, akm, now) != NULL);
            /* Exact replay is rejected even after cache slot is dropped */
            lwac_ft_cache_drop_mac(&ap2, cl);
            lwac_ft_peer_ingest(&ap2, ip1, c1.pkt[0], c1.len[0], now);
            assert(lwac_ft_cache_find(&ap2, &ap2.auth.wlans[0], cl, akm, now) == NULL);
            /* Re-push fresh packet with next sequence number to continue roam test */
            c1.count = 0;
            lwac_ft_peer_push_key(&tmp, &ap1.auth.wlans[0], &ap1.stas[0], now);
            lwac_ft_peer_ingest(&ap2, ip1, c1.pkt[0], c1.len[0], now);
            assert(lwac_ft_cache_find(&ap2, &ap2.auth.wlans[0], cl, akm, now) != NULL);
        }
        /* FT Authentication on AP2 succeeds using cached peer key (no local joined entry!) */
        memset(sn, 0x51, 32);
        assert(lwac_ft_r1(ap1.stas[0].pmk, (const uint8_t *)"ft-vector-ssid", 14, ap1.auth.wlans[0].mdid,
                          ap1.sb.ac_mac, 6, ap1.sb.ac_mac, cl, n0, r1, n1) == 0);
        n = g_ft_auth(b, "00", sn, "3603a1b200", "020000000100");
        memmove(b + 6 + 40, b + 6 + 25, n - 31); n += 15;
        memcpy(b + 6 + 24, n0, 16);
        b[6 + 19] = (uint8_t)akm; b[6 + 20] = a ? 0 : 0xc0;
        memset(dg, 0, 30);
        lw_put_be16(dg + 2, (uint16_t)(24 + n)); lw_put_be16(dg + 4, 0x2000 | 3);
        dg[6] = 0xb0;
        memcpy(dg + 10, ap2.auth.wlans[0].bssid, 6); memcpy(dg + 16, cl, 6); memcpy(dg + 22, ap2.auth.wlans[0].bssid, 6);
        memcpy(dg + 30, b, n);
        s2.sb_data_cnt = 0;
        lwac_sta_handle_data(&ap2, dg, 30 + n);
        assert(s2.sb_data_cnt == 1 && lw_le16(s2.last_sb_data + 34) == 0);

        /* AP2 sends FT_MSG_LEFT -> AP1 sends DeleteMobile AND keeps key in ft_cache for return roam */
        {
            struct lwac_app tmp = ap2;
            tmp.test_ft_send = ft_cap_send; tmp.test_ctx = &c2;
            lwac_ft_peer_push_left(&tmp, cl);
            assert(c2.count == 1 && c2.dst[0] == ip1);
            s1.sb_ctrl_cnt = 0;
            lwac_ft_peer_ingest(&ap1, ip2, c2.pkt[0], c2.len[0], now);
            assert(s1.sb_ctrl_cnt == 1 && lwac_peer_find(&ap1, cl) == NULL);
            assert(lwac_ft_cache_find(&ap1, &ap1.auth.wlans[0], cl, akm, now) != NULL);
            /* Replayed FT_MSG_LEFT must be ignored */
            ap1.peers[0].used = 1; ap1.peers[0].radio = 0; ap1.peers[0].wlan_id = 3;
            ap1.peers[0].aid = 8; ap1.peers[0].since_ms = now - 1000;
            memcpy(ap1.peers[0].mac, cl, 6);
            ap1.peer_top = 1;
            s1.sb_ctrl_cnt = 0;
            lwac_ft_peer_ingest(&ap1, ip2, c2.pkt[0], c2.len[0], now);
            assert(s1.sb_ctrl_cnt == 0 && lwac_peer_find(&ap1, cl) != NULL);
            memset(&ap1.peers[0], 0, sizeof(ap1.peers[0])); ap1.peer_top = 0;
        }
        /* Return FT Authentication on AP1 succeeds using preserved ft_cache key */
        memcpy(dg + 10, ap1.auth.wlans[0].bssid, 6); memcpy(dg + 22, ap1.auth.wlans[0].bssid, 6);
        s1.sb_data_cnt = 0;
        lwac_sta_handle_data(&ap1, dg, 30 + n);
        assert(s1.sb_data_cnt == 1 && lw_le16(s1.last_sb_data + 34) == 0);
    }
    printf("PASS test_ft_peer_sync\n");
}

static void test_ft_pmkr1_sz_interop(void)
{
    static const uint8_t sz_r0kh[17] = {
        'C','8','-','A','6','-','0','8','-','5','1','-','C','8','-','B','0'
    };
    uint8_t sec[16];
    uint8_t cl[6] = { 0xa0, 0x47, 0xd7, 0x5f, 0x33, 0x54 };
    uint8_t sz_mac[6] = { 0xc8, 0xa6, 0x08, 0x11, 0xc8, 0xb0 };
    uint32_t ip_sz = htonl(0x0a600015u), ip_bad = htonl(0x0a000099u);
    int64_t now = lwac_mono_ms();
    int a;

    for (a = 0; a < 16; a++) sec[a] = (uint8_t)(0x42 + a);

    for (a = 0; a < 3; a++) {
        /* 0: FT-PSK, 1: FT-SAE, 2: FT-DOT1X */
        enum lwac_akm akm = a == 0 ? LWAC_AKM_FT_PSK : a == 1 ? LWAC_AKM_FT_SAE : LWAC_AKM_FT_DOT1X;
        struct lwac_app ap;
        struct sim_ctx sc;
        struct lwac_wlan_auth *w;
        uint8_t xxkey[32], r0_name[16], r1[32], r1_name[16];
        uint8_t pt[150], pkt[18 + 150 + 16];
        uint8_t sn[32], an[32], kck[16], kek[16], tk[16], mic[16];
        uint8_t b[256], dg[320], rsn[48], mde[5], fte[128];
        struct ft_cap cap;
        size_t n, flen, rlen;
        uint32_t wall = (uint32_t)time(NULL);
        int i;

        memset(&ap, 0, sizeof(ap));
        memset(&sc, 0, sizeof(sc));
        memset(&cap, 0, sizeof(cap));
        ap.ft_fd = -1;
        ap.test_sb_send = sim_sb_send;
        ap.test_ctx = &sc;
        ap.sb.state = LWAC_ST_RUN; ap.sb.keyed = 1;
        memset(ap.sb.keys.mic_key, 0x33, 16);
        ap.sb.ac_mac[0] = 0x02; ap.sb.ac_mac[1] = 0x52; ap.sb.ac_mac[2] = 0x4d;
        ap.sb.ac_mac[3] = 0x43; ap.sb.ac_mac[4] = 0x00; ap.sb.ac_mac[5] = 0x18;
        ap.auth.has_ft_secret = 1; memcpy(ap.auth.ft_secret, sec, 16);
        ap.auth.ft_peer_count = 1; ap.auth.ft_peers[0] = ip_sz;

        w = &ap.auth.wlans[0];
        w->used = 1; w->radio = 0; w->wlan_id = 3; w->vlan = a == 2 ? 30 : 1;
        w->sec = a == 0 ? LWAC_SEC_PSK : a == 1 ? LWAC_SEC_SAE : LWAC_SEC_DOT1X;
        w->bssid[0] = 0x24; w->bssid[1] = 0x79; w->bssid[2] = 0x2a;
        w->bssid[3] = 0x3d; w->bssid[4] = 0x0d; w->bssid[5] = 0x78;
        w->ssid_len = 11; memcpy(w->ssid, "sz-zd-mixed", 11);
        w->has_mdid = 1; w->mdid[0] = 0x77; w->mdid[1] = 0x77;
        w->has_gtk = 1; w->gtk_id = 1; memset(w->gtk, 0x80, 16);
        w->pmf = a == 1 ? 2 : 0;
        w->has_igtk = 1; w->igtk_id = 4; memset(w->igtk, 0xb0, 16);
        w->has_pmk = (a == 0);
        memset(w->pmk, 0x55, 32);
        w->rsn_len = (uint8_t)hex_to_bin("30180100000fac040100000fac040200000fac00000fac000000", w->rsn, sizeof(w->rsn));
        w->rsn[19] = a == 0 ? 2 : a == 1 ? 8 : 1;
        w->rsn[23] = (uint8_t)akm;
        if (a == 1) w->rsn[24] = 0xc0;

        /* Derive PMK-R1 as SZ ftbridge would: r0kh = 17-byte ASCII BSSID, r1kh = shared ZD/UL ac_mac */
        for (i = 0; i < 32; i++) xxkey[i] = (uint8_t)(0xc0 + i);
        assert(lwac_ft_r1(xxkey, (const uint8_t *)"sz-zd-mixed", 11, w->mdid,
                          sz_r0kh, 17, ap.sb.ac_mac, cl, r0_name, r1, r1_name) == 0);

        /* Build encrypted RFT1 FT_MSG_PMKR1 (type=4, akm=0 meaning any matching FT AKM) */
        memset(pt, 0, sizeof(pt));
        pt[0] = 4;
        lw_put_be32(pt + 1, wall);
        memcpy(pt + 5, cl, 6);
        memcpy(pt + 11, w->mdid, 2);
        pt[13] = 0; /* any FT AKM */
        pt[14] = 11;
        lw_put_be16(pt + 15, w->vlan);
        lw_put_be32(pt + 17, 3600);
        memcpy(pt + 21, "sz-zd-mixed", 11);
        memcpy(pt + 53, r1, 32);
        memcpy(pt + 85, r1_name, 16);
        pt[101] = 17;
        memcpy(pt + 102, sz_r0kh, 17);

        memcpy(pkt, "RFT1", 4);
        pkt[4] = 1;
        memcpy(pkt + 5, sz_mac, 6);
        pkt[11] = 1; pkt[12] = 2; pkt[13] = 3;
        lw_put_be32(pkt + 14, 1);
        assert(lwac_aes_ccm_encrypt(sec, pkt + 5, pkt, 18, pt, sizeof(pt), pkt + 18, 16) == 0);

        /* Unauthorized IP rejected */
        lwac_ft_peer_ingest(&ap, ip_bad, pkt, sizeof(pkt), now);
        assert(lwac_ft_cache_find_r1(&ap, w, cl, akm, sz_r0kh, 17, r1_name, now) == NULL);

        /* Bad tag rejected */
        pkt[sizeof(pkt) - 1] ^= 0x80;
        lwac_ft_peer_ingest(&ap, ip_sz, pkt, sizeof(pkt), now);
        assert(lwac_ft_cache_find_r1(&ap, w, cl, akm, sz_r0kh, 17, r1_name, now) == NULL);
        pkt[sizeof(pkt) - 1] ^= 0x80;

        /* Valid FT_MSG_PMKR1 accepted */
        lwac_ft_peer_ingest(&ap, ip_sz, pkt, sizeof(pkt), now);
        assert(lwac_ft_cache_find_r1(&ap, w, cl, akm, sz_r0kh, 17, r1_name, now) != NULL);

        /* Replay rejected */
        lwac_ft_cache_drop_mac(&ap, cl);
        lwac_ft_peer_ingest(&ap, ip_sz, pkt, sizeof(pkt), now);
        assert(lwac_ft_cache_find_r1(&ap, w, cl, akm, sz_r0kh, 17, r1_name, now) == NULL);

        /* Expired TTL rejected */
        lw_put_be32(pkt + 14, 2);
        lw_put_be32(pt + 1, wall - 4000);
        assert(lwac_aes_ccm_encrypt(sec, pkt + 5, pkt, 18, pt, sizeof(pt), pkt + 18, 16) == 0);
        lwac_ft_peer_ingest(&ap, ip_sz, pkt, sizeof(pkt), now);
        assert(lwac_ft_cache_find_r1(&ap, w, cl, akm, sz_r0kh, 17, r1_name, now) == NULL);

        /* Fresh valid FT_MSG_PMKR1 for full FT Auth + Reassoc */
        lw_put_be32(pkt + 14, 3);
        lw_put_be32(pt + 1, wall);
        assert(lwac_aes_ccm_encrypt(sec, pkt + 5, pkt, 18, pt, sizeof(pt), pkt + 18, 16) == 0);
        lwac_ft_peer_ingest(&ap, ip_sz, pkt, sizeof(pkt), now);

        /* Frame 1: FT Auth Request from STA carrying 1-AKM RSN IE, PMKR0Name, and 17-byte ASCII R0KH-ID */
        {
            uint8_t sta_rsn[22] = {
                0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
                0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00,
                0x00, 0x0f, 0xac, (uint8_t)akm, (uint8_t)(a == 1 ? 0xc0 : 0x00), 0x00
            };
            memset(sn, 0x61, 32);
            memset(b, 0, sizeof(b));
            n = 0;
            lw_put_le16(b + n, 2); n += 2; /* FT */
            lw_put_le16(b + n, 1); n += 2; /* seq 1 */
            lw_put_le16(b + n, 0); n += 2;
            memcpy(b + n, sta_rsn, 22); n += 22;
            b[7] = 38; /* RSN len = 20 + 18 (PMKID) */
            lw_put_le16(b + n, 1); n += 2;
            memcpy(b + n, r0_name, 16); n += 16;
            b[n++] = 54; b[n++] = 3; b[n++] = 0x77; b[n++] = 0x77; b[n++] = 0;
            b[n++] = 55; b[n++] = (uint8_t)(82 + 2 + 17);
            n += 2 + 16 + 32; /* mic_ctrl + mic + anonce */
            memcpy(b + n, sn, 32); n += 32;
            b[n++] = 3; b[n++] = 17; memcpy(b + n, sz_r0kh, 17); n += 17;

            memset(dg, 0, 30);
            lw_put_be16(dg + 2, (uint16_t)(24 + n)); lw_put_be16(dg + 4, 0x2000 | 3);
            dg[6] = 0xb0;
            memcpy(dg + 10, w->bssid, 6); memcpy(dg + 16, cl, 6); memcpy(dg + 22, w->bssid, 6);
            memcpy(dg + 30, b, n);
            sc.sb_data_cnt = 0;
            lwac_sta_handle_data(&ap, dg, 30 + n);
            assert(sc.sb_data_cnt == 1 && lw_le16(sc.last_sb_data + 34) == 0);
            /* Extract ANonce from FT Auth Response (6 + 44(RSN) + 5(MDE) + 20(FTE hdr) = 75) */
            memcpy(an, sc.last_sb_data + 30 + 6 + 44 + 5 + 20, 32);
            /* Verify 17-byte ASCII R0KH-ID echoed in Auth Response FTE */
            assert(sc.last_sb_data[30 + 6 + 44 + 5 + 1] == 82 + 8 + 19);
            assert(memcmp(sc.last_sb_data + 30 + 6 + 44 + 5 + 94, sz_r0kh, 17) == 0);

            /* Frame 3: Reassociation Request with MIC computed from SZ-derived PMK-R1 */
            lwac_ft_ptk_of_r1(r1, w->bssid, cl, an, sn, kck, kek, tk);
            memcpy(rsn, sta_rsn, 22);
            rsn[1] = 38;
            rsn[22] = 1; rsn[23] = 0;
            memcpy(rsn + 24, r1_name, 16);
            rlen = 40;
        }
        mde[0] = 54; mde[1] = 3; mde[2] = 0x77; mde[3] = 0x77; mde[4] = 0;
        flen = 84;
        memset(fte, 0, sizeof(fte));
        fte[0] = 55; fte[3] = 3;
        memcpy(fte + 20, an, 32);
        memcpy(fte + 52, sn, 32);
        fte[flen++] = 1; fte[flen++] = 6; memcpy(fte + flen, ap.sb.ac_mac, 6); flen += 6;
        fte[flen++] = 3; fte[flen++] = 17; memcpy(fte + flen, sz_r0kh, 17); flen += 17;
        fte[1] = (uint8_t)(flen - 2);
        assert(lwac_ft_mic(kck, cl, w->bssid, 5, rsn, rlen, mde, 5, fte, flen, NULL, 0, mic) == 0);
        memcpy(fte + 4, mic, 16);

        memset(b, 0, sizeof(b));
        n = 0;
        lw_put_le16(b + n, 0x0431); n += 2;
        lw_put_le16(b + n, 10); n += 2;
        memcpy(b + n, w->bssid, 6); n += 6;
        memcpy(b + n, rsn, rlen); n += rlen;
        memcpy(b + n, mde, 5); n += 5;
        memcpy(b + n, fte, flen); n += flen;

        memset(dg, 0, 30);
        lw_put_be16(dg + 2, (uint16_t)(24 + n)); lw_put_be16(dg + 4, 0x2000 | 3);
        dg[6] = 0x20; /* Reassoc Req */
        memcpy(dg + 10, w->bssid, 6); memcpy(dg + 16, cl, 6); memcpy(dg + 22, w->bssid, 6);
        memcpy(dg + 30, b, n);
        sc.sb_ctrl_cnt = 0;
        lwac_sta_handle_data(&ap, dg, 30 + n);
        assert(sc.sb_ctrl_cnt == 1 && ap.stas[0].state == LWAC_STA_FT_ADD);
        assert(ap.stas[0].ft_akm == LWAC_AKM_OPEN); /* must NOT re-push pmk_r1 as xxkey */
        {
            uint8_t ok_pl[2] = { 0, 0 };
            ap.test_ft_send = NULL;
            ap.test_ctx = &sc;
            lwac_sta_mob_answer(&ap, ap.stas[0].mob_seq, ok_pl, 2);
            assert(ap.stas[0].state == LWAC_STA_FT_KEY);
            lwac_sta_mob_answer(&ap, ap.stas[0].mob_seq, ok_pl, 2);
            assert(ap.stas[0].state == LWAC_STA_JOINED);
            assert(ap.stas[0].ft_akm == LWAC_AKM_OPEN);
            {
                struct lwac_app tmp = ap;
                cap.count = 0;
                tmp.test_ft_send = ft_cap_send;
                tmp.test_ctx = &cap;
                lwac_ft_peer_push_key(&tmp, w, &ap.stas[0], now);
                assert(cap.count == 0); /* SZ-sourced PMK-R1 client must never be re-pushed as xxkey */
            }
        }

        /* Verify FT-PSK pushes FT_MSG_KEY so SZ hostapd can receive PMK-R1 */
        if (a == 0) {
            struct lwac_app tmp = ap;
            cap.count = 0;
            tmp.test_ft_send = ft_cap_send; tmp.test_ctx = &cap;
            ap.stas[0].ft_akm = LWAC_AKM_FT_PSK;
            ap.stas[0].ft_until_ms = now + 60000;
            memcpy(ap.stas[0].pmk, w->pmk, 32);
            lwac_ft_peer_push_key(&tmp, w, &ap.stas[0], now);
            assert(cap.count == 1 && cap.dst[0] == ip_sz);
        }
    }
    printf("PASS test_ft_pmkr1_sz_interop\n");
}

static void test_sae_pmksa_cache(void)
{
    struct lwac_app app;
    struct sim_ctx sc;
    struct lwac_wlan_auth *w;
    uint8_t cl[6] = { 0x48, 0x8f, 0x4c, 0x55, 0x33, 0x11 };
    uint8_t pmkid[16];
    uint8_t dg[256], body[160];
    size_t blen = 0;
    uint8_t akm_out;
    int64_t now = lwac_mono_ms();
    int i;

    memset(&app, 0, sizeof(app));
    memset(&sc, 0, sizeof(sc));
    app.ft_fd = -1;
    app.test_sb_send = sim_sb_send;
    app.test_ctx = &sc;
    app.sb.state = LWAC_ST_RUN;
    app.sb.keyed = 1;
    memset(app.sb.keys.mic_key, 0x22, 16);
    app.auth.profile = LWAC_PROF_ZD1051;

    w = &app.auth.wlans[0];
    w->used = 1; w->radio = 0; w->wlan_id = 24; w->vlan = 1;
    w->sec = LWAC_SEC_PSK_SAE;
    w->bssid[0] = 0xc8; w->bssid[1] = 0x08; w->bssid[2] = 0x73;
    w->bssid[3] = 0xdc; w->bssid[4] = 0x66; w->bssid[5] = 0x08;
    w->ssid_len = 11; memcpy(w->ssid, "zz-roam-mnf", 11);
    strcpy(w->pass, "zz-m2-mix-pass-123");
    w->pass_len = 18;
    w->pmf = 1; w->has_gtk = 1; w->gtk_id = 1; w->has_igtk = 1; w->igtk_id = 4;

    /* Seed a joined SAE client */
    app.stas[0].state = LWAC_STA_JOINED;
    memcpy(app.stas[0].mac, cl, 6);
    memcpy(app.stas[0].bssid, w->bssid, 6);
    app.stas[0].radio = 0; app.stas[0].wlan_id = 24; app.stas[0].aid = 5;
    app.stas[0].akm = LWAC_AKM_SAE; app.stas[0].pmf = 1;
    app.stas[0].have_sae_pmk = 1; app.stas[0].sae_fresh = 0;
    for (i = 0; i < 32; i++) app.stas[0].sae_pmk[i] = (uint8_t)(0x40 + i);
    for (i = 0; i < 16; i++) pmkid[i] = (uint8_t)(0x70 + i);
    memcpy(app.stas[0].sae_pmkid, pmkid, 16);

    app.peers[0].used = 1; app.peers[0].radio = 0; app.peers[0].wlan_id = 24;
    app.peers[0].aid = 5; app.peers[0].since_ms = now - 2000;
    memcpy(app.peers[0].mac, cl, 6);
    app.peer_top = 1;

    /* Roam eviction preserves SAE PMKSA in LWAC_STA_CACHED */
    lwac_sta_peer_left(&app, cl, now);
    assert(app.stas[0].state == LWAC_STA_CACHED && app.stas[0].have_sae_pmk == 1 && app.stas[0].sae_fresh == 0);
    assert(app.stas[0].aid == 0 && lwac_peer_find(&app, cl) == NULL);

    /* Returning Reassoc WITH matching PMKID succeeds (status == 0, Add Mobile sent) */
    memset(body, 0, sizeof(body));
    lw_put_le16(body, 0x0431); lw_put_le16(body + 2, 10);
    memcpy(body + 4, w->bssid, 6);
    blen = 10;
    body[blen++] = 1; body[blen++] = 4; body[blen++] = 0x82; body[blen++] = 0x84; body[blen++] = 0x8b; body[blen++] = 0x96;
    body[blen++] = 48; body[blen++] = 38;
    lw_put_le16(body + blen, 1); blen += 2;
    memcpy(body + blen, "\x00\x0f\xac\x04", 4); blen += 4;
    lw_put_le16(body + blen, 1); blen += 2;
    memcpy(body + blen, "\x00\x0f\xac\x04", 4); blen += 4;
    lw_put_le16(body + blen, 1); blen += 2;
    memcpy(body + blen, "\x00\x0f\xac\x08", 4); blen += 4;
    lw_put_le16(body + blen, 0x00c0); blen += 2;
    lw_put_le16(body + blen, 1); blen += 2;
    memcpy(body + blen, pmkid, 16); blen += 16;

    memset(dg, 0, 30);
    lw_put_be16(dg + 2, (uint16_t)(24 + blen)); lw_put_be16(dg + 4, 0x2000 | 24);
    dg[6] = 0x20; /* Reassoc Req */
    memcpy(dg + 10, w->bssid, 6); memcpy(dg + 16, cl, 6); memcpy(dg + 22, w->bssid, 6);
    memcpy(dg + 30, body, blen);
    sc.sb_ctrl_cnt = 0; sc.sb_data_cnt = 0;
    lwac_sta_handle_data(&app, dg, 30 + blen);
    assert(sc.sb_ctrl_cnt == 1 && app.stas[0].state == LWAC_STA_M1_SENT && app.stas[0].aid != 0);

    /* Deauth preserves SAE PMKSA in LWAC_STA_CACHED and sends Delete Mobile only when aid != 0 */
    dg[6] = 0xc0; /* Deauth */
    lw_put_be16(dg + 2, 26); lw_put_le16(dg + 30, 3);
    sc.sb_ctrl_cnt = 0;
    lwac_sta_handle_data(&app, dg, 32);
    assert(sc.sb_ctrl_cnt == 1 && app.stas[0].state == LWAC_STA_CACHED && app.stas[0].have_sae_pmk == 1 && app.stas[0].aid == 0);
    /* Second deauth sends NO Delete Mobile */
    sc.sb_ctrl_cnt = 0;
    lwac_sta_handle_data(&app, dg, 32);
    assert(sc.sb_ctrl_cnt == 0 && app.stas[0].state == LWAC_STA_CACHED);

    /* Returning Reassoc WITHOUT PMKID is refused with status 53 */
    dg[6] = 0x20;
    blen = 10 + 6 + 22;
    body[17] = 20; /* RSN len without PMKID */
    lw_put_be16(dg + 2, (uint16_t)(24 + blen));
    memcpy(dg + 30, body, blen);
    sc.sb_data_cnt = 0;
    lwac_sta_handle_data(&app, dg, 30 + blen);
    assert(sc.sb_data_cnt == 1 && lw_le16(sc.last_sb_data + 32) == 53);

    /* Password change in reload clears cached SAE PMK */
    {
        char path[64];
        FILE *f;
        snprintf(path, sizeof(path), "/tmp/test_sae_cache_%d.conf", (int)getpid());
        f = fopen(path, "w"); assert(f);
        fprintf(f, "sta_profile=zd1051\nbssid=c8:08:73:dc:66:08\nssid_hex=7a7a2d726f616d2d6d6e66\nsecurity=mixed\npmf=1\npassphrase=different-pass-999\n");
        fclose(f);
        app.auth_path = path;
        assert(lwac_sta_reload_auth(&app) == 0);
        unlink(path);
        assert(!app.stas[0].have_sae_pmk);
    }
    (void)akm_out;
    printf("PASS test_sae_pmksa_cache\n");
}

struct tun_cap {
    int nb_cnt, sb_cnt;
    uint8_t nb_buf[4][2048];
    size_t nb_len[4];
    int nb_is_data[4];
    uint8_t sb_buf[4][2048];
    size_t sb_len[4];
    int sb_is_data[4];
};

static int tun_nb_send(void *ctx, int is_data, const uint8_t *buf, size_t len)
{
    struct tun_cap *c = ctx;
    if (c->nb_cnt < 4 && len <= 2048) {
        memcpy(c->nb_buf[c->nb_cnt], buf, len);
        c->nb_len[c->nb_cnt] = len;
        c->nb_is_data[c->nb_cnt] = is_data;
    }
    c->nb_cnt++;
    return 0;
}

static int tun_sb_send(void *ctx, int is_data, const uint8_t *buf, size_t len)
{
    struct tun_cap *c = ctx;
    if (c->sb_cnt < 4 && len <= 2048) {
        memcpy(c->sb_buf[c->sb_cnt], buf, len);
        c->sb_len[c->sb_cnt] = len;
        c->sb_is_data[c->sb_cnt] = is_data;
    }
    c->sb_cnt++;
    return 0;
}

static void make_d11_data(uint8_t *out, uint8_t flag, uint8_t frag_id, uint16_t status,
                          uint8_t fc0, uint8_t fc1, const uint8_t *pay, size_t pay_len)
{
    size_t hdrlen = ((fc1 & 3) == 3 ? 30 : 24) + ((fc0 & 0xf0) == 0x80 ? 4 : 0);
    out[0] = flag;
    out[1] = frag_id;
    lw_put_be16(out + 2, (uint16_t)(hdrlen + pay_len));
    lw_put_be16(out + 4, status);
    memset(out + 6, 0, hdrlen);
    out[6] = fc0;
    out[7] = fc1;
    memcpy(out + 6 + hdrlen, pay, pay_len);
}

static void test_data_tunnel(void)
{
    /* 1. AES-128-CBC round-trip (multi-block, in-place, invalid lengths) */
    {
        uint8_t key[16], iv[16], plain[48], buf[48];
        size_t i;
        for (i = 0; i < 16; i++) { key[i] = (uint8_t)(0x10 + i); iv[i] = (uint8_t)(0xa0 + i); }
        for (i = 0; i < 48; i++) plain[i] = (uint8_t)(i * 7 + 3);
        assert(lwac_aes_cbc_encrypt(key, iv, plain, 0, buf) == -1);
        assert(lwac_aes_cbc_encrypt(key, iv, plain, 15, buf) == -1);
        assert(lwac_aes_cbc_decrypt(key, iv, plain, 17, buf) == -1);
        memcpy(buf, plain, 48);
        assert(lwac_aes_cbc_encrypt(key, iv, buf, 48, buf) == 0);
        assert(memcmp(buf, plain, 48) != 0);
        assert(lwac_aes_cbc_decrypt(key, iv, buf, 48, buf) == 0);
        assert(memcmp(buf, plain, 48) == 0);
    }

    /* 2. derive_session_keys exposes full 16-byte data_iv matching ccm_nonce prefix */
    {
        uint8_t psk[32], sid[4] = { 1, 2, 3, 4 };
        uint8_t ap[6] = { 0x24, 0x79, 0x2a, 0x3d, 0x0d, 0x70 };
        uint8_t ac[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
        uint8_t an[16], xn[16], wn[16];
        struct lwac_keys k;
        memset(psk, 0x5a, 32);
        memset(an, 0x11, 16); memset(xn, 0x22, 16); memset(wn, 0x33, 16);
        assert(lwac_derive_session_keys(psk, 32, sid, ap, ac, an, xn, wn, &k) == 0);
        assert(memcmp(k.data_iv, k.ccm_nonce, LWAC_CCM_NONCE_LEN) == 0);
        assert(memcmp(k.data_iv, k.rekey_key + 16, 16) == 0);
    }

    /* 3. SysInfo tun_enc capture-and-clear across all kept profiles + 200.19 */
    {
        static const struct { enum lwac_profile p; int off; } cases[] = {
            { LWAC_PROF_ZD1051,  0x6f },
            { LWAC_PROF_UL20015, 0x6f },
            { LWAC_PROF_ZD1031,  0x6f },
            { LWAC_PROF_ZD1012,  0x6d },
            { LWAC_PROF_UL2007,  0x6d },
            { LWAC_PROF_UL20019, 0x73 },
            { LWAC_PROF_ZD9123,  0x41 },
        };
        size_t i;
        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            uint8_t el[512], te = 0xff;
            memset(el, 0, sizeof(el));
            el[0] = LWAPP_EL_VENDOR;
            lw_put_be16(el + 1, 4 + 256);
            lw_put_be32(el + 3, 0x00168168u);
            lw_put_be16(el + 7, 0x000a);
            lw_put_be16(el + 9, 252);
            el[7 + cases[i].off] = 1;
            assert(lwac_extract_clear_sysinfo_tun_enc(el, 3 + 4 + 256, cases[i].p, &te) == 1);
            assert(te == 1);
            assert(el[7 + cases[i].off] == 0);
        }
    }

    /* 4. auth.conf tunnel=1 parsing, local_bridge flag cleared, offline join rejected */
    {
        struct lwac_app app;
        struct tun_cap cap;
        char path[64];
        FILE *f;
        uint8_t mob[512], tk[16] = { 1, 2, 3 };
        uint8_t sta[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee };
        uint8_t assoc[64];
        size_t mlen = 0, alen = 0;
        uint8_t dg[128];

        memset(&app, 0, sizeof(app));
        memset(&cap, 0, sizeof(cap));
        app.test_nb_send = tun_nb_send;
        app.test_sb_send = tun_sb_send;
        app.test_ctx = &cap;
        snprintf(path, sizeof(path), "/tmp/test_tunnel_%d.conf", (int)getpid());
        f = fopen(path, "w"); assert(f);
        fprintf(f,
            "sta_profile=ul2007\n"
            "\n[wlan]\n"
            "radio=0\nwlan_id=2\nbssid=24:79:2a:3d:0d:78\n"
            "ssid_hex=74756e\nakm=open\nvlan=4000\ntunnel=1\n");
        fclose(f);
        assert(lwac_auth_load(&app.auth, path) == 0);
        unlink(path);
        assert(app.auth.wlans[0].used && app.auth.wlans[0].tunnel == 1);

        assert(lwac_build_add_mobile(LWAC_PROF_UL2007, &app.auth.wlans[0], sta, 1, 0x0411, 10, 0, 0,
                                     NULL, 0, NULL, 0, NULL, 0, NULL, 0, mob, sizeof(mob), &mlen) == 0);
        /* AddMobile(93) + TLV(3) = 96; Vendor(104)+len(2)+OUI(4)+sub(0x0d) -> mob[96+3+4+0x0d] */
        assert((lw_be16(mob + 96 + 3 + 4 + 0x0d) & 1) == 0);
        assert(lwac_build_update_mobile_key(LWAC_PROF_UL2007, &app.auth.wlans[0], sta, tk, 0, 0,
                                            mob, sizeof(mob), &mlen) == 0);
        assert((lw_be16(mob + 3 + 0x09) & 1) == 0);

        /* Offline: open Assoc Req refused with status=1 and no blocked refusal logged */
        app.nb.online = 0;
        memset(assoc, 0, sizeof(assoc));
        lw_put_le16(assoc, 0x0411);
        lw_put_le16(assoc + 2, 10);
        assoc[4] = 0; assoc[5] = 3; memcpy(assoc + 6, "tun", 3);
        alen = 9;
        dg[0] = 0x00; dg[1] = 0x00;
        lw_put_be16(dg + 2, (uint16_t)(24 + alen));
        lw_put_be16(dg + 4, 0x2002);
        memset(dg + 6, 0, 24);
        dg[6] = 0x00; /* Assoc Req */
        memcpy(dg + 10, app.auth.wlans[0].bssid, 6);
        memcpy(dg + 16, sta, 6);
        memcpy(dg + 30, assoc, alen);
        lwac_sb_handle_data(&app, dg, 30 + alen);
        assert(cap.sb_cnt == 1 && lw_le16(cap.sb_buf[0] + 32) == 1);
        assert(app.store.count == 0);

        /* Online: Assoc Req accepted (Add Mobile queued) */
        cap.sb_cnt = 0;
        app.nb.online = 1;
        app.sb.state = LWAC_ST_RUN;
        app.sb.keyed = 1;
        lwac_sb_handle_data(&app, dg, 30 + alen);
        assert(cap.sb_cnt == 1 && cap.sb_is_data[0] == 0);
        lwac_auth_free(&app.auth);
    }

    /* 5. Keepalive, plaintext relay, encrypted relay (all pad cases), radio=7 bcast, 2-frag & auto-split */
    {
        struct lwac_app app;
        struct tun_cap cap;
        uint8_t pay[1500], raw[2048], dec[2048];
        uint8_t ap_mac[6] = { 0x24, 0x79, 0x2a, 0x3d, 0x0d, 0x70 };
        size_t i;

        memset(&app, 0, sizeof(app));
        memset(&cap, 0, sizeof(cap));
        app.test_nb_send = tun_nb_send;
        app.test_sb_send = tun_sb_send;
        app.test_ctx = &cap;
        app.nb.enabled = 1;
        app.nb.online = 1;
        app.nb.keyed = 1;
        app.nb.fd_ctrl = -1;
        app.nb.fd_data = -1;
        memcpy(app.nb.ap_mac, ap_mac, 6);
        for (i = 0; i < 16; i++) {
            app.nb.keys.mic_key[i] = (uint8_t)(0x40 + i);
            app.nb.keys.data_iv[i] = (uint8_t)(0x80 + i);
        }

        /* Keepalive on tick */
        app.sb.disc_req_len = app.sb.join_req_len = 64;
        app.nb.last_echo_sent_ms = 20000;
        app.nb.last_rx_ms = 20000;
        app.nb.last_ka_sent_ms = 0;
        lwac_nb_tick(&app, 26000);
        assert(cap.nb_cnt == 1 && cap.nb_is_data[0] == 1 && cap.nb_len[0] == 12);
        assert(cap.nb_buf[0][0] == 0x30 && lw_be16(cap.nb_buf[0] + 2) == 6 && memcmp(cap.nb_buf[0] + 6, ap_mac, 6) == 0);

        /* Plaintext upstream + downstream (tun_enc = 0) */
        cap.nb_cnt = cap.sb_cnt = 0;
        app.nb.tun_enc = 0;
        memcpy(pay, "\xaa\xaa\x03\x00\x00\x00\x08\x00" "hello-plain", 19);
        make_d11_data(raw, 0x00, 0, 0x0002, 0x08, 0x01, pay, 19);
        lwac_sb_handle_data(&app, raw, 30 + 19);
        assert(cap.nb_cnt == 1 && cap.nb_len[0] == 30 + 19 && memcmp(cap.nb_buf[0], raw, 30 + 19) == 0);

        lwac_nb_handle_data(&app, raw, 30 + 19);
        assert(cap.sb_cnt == 1 && cap.sb_len[0] == 30 + 19 && memcmp(cap.sb_buf[0], raw, 30 + 19) == 0);

        /* Encrypted upstream + downstream: (a) non-mult-16, (b) mult-16 no 0x80, (c) mult-16 with 0x80 */
        app.nb.tun_enc = 1;
        {
            static const size_t lens[3] = { 19, 32, 32 };
            size_t c;
            for (c = 0; c < 3; c++) {
                size_t plen = lens[c], elen, pad_exp;
                uint8_t flag = (c == 1) ? 0x08 : 0x00; /* radio=1 and radio=0 upstream */
                uint8_t fc1 = (c == 1) ? 0x02 : 0x01;
                memset(pay, 0x11, plen);
                memcpy(pay, "\xaa\xaa\x03\x00\x00\x00\x08\x00", 8);
                if (c == 2) pay[20] = 0x80;
                pad_exp = (plen & 15) ? (16 - (plen & 15)) : (c == 2 ? 16 : 0);

                cap.nb_cnt = cap.sb_cnt = 0;
                make_d11_data(raw, flag, 0, 0x0002, 0x08, fc1, pay, plen);
                lwac_sb_handle_data(&app, raw, 30 + plen);
                assert(cap.nb_cnt == 1 && cap.nb_is_data[0] == 1);
                assert((lw_be16(cap.nb_buf[0] + 4) & 0x1000) == 0x1000);
                elen = cap.nb_len[0] - 30;
                assert(elen == plen + pad_exp);
                assert(lwac_aes_cbc_decrypt(app.nb.keys.mic_key, app.nb.keys.data_iv,
                                            cap.nb_buf[0] + 30, elen, dec) == 0);
                assert(memcmp(dec, pay, plen) == 0);

                /* Feed encrypted packet back downstream (also verify radio=7 broadcast on c==1) */
                if (c == 1) cap.nb_buf[0][0] = 0x38;
                lwac_nb_handle_data(&app, cap.nb_buf[0], cap.nb_len[0]);
                assert(cap.sb_cnt == 1 && cap.sb_is_data[0] == 1);
                assert(cap.sb_len[0] == 30 + plen);
                if (c == 1) assert(cap.sb_buf[0][0] == 0x38);
                assert((lw_be16(cap.sb_buf[0] + 4) & 0x1000) == 0);
                assert(lw_be16(cap.sb_buf[0] + 2) == 24 + plen);
                assert(memcmp(cap.sb_buf[0] + 30, pay, plen) == 0);
            }
        }

        /* Encrypted MTU-overflow auto-split (> 1472 B) -> 2 encrypted fragments */
        cap.nb_cnt = cap.sb_cnt = 0;
        memset(pay, 0x42, 1460);
        memcpy(pay, "\xaa\xaa\x03\x00\x00\x00\x08\x00", 8);
        make_d11_data(raw, 0x00, 0, 0x0002, 0x08, 0x01, pay, 1460);
        lwac_sb_handle_data(&app, raw, 30 + 1460);
        assert(cap.nb_cnt == 2);
        assert((cap.nb_buf[0][0] & 0x03) == 0x02 && cap.nb_buf[0][1] != 0);
        assert((cap.nb_buf[1][0] & 0x03) == 0x01 && cap.nb_buf[1][1] == cap.nb_buf[0][1]);
        assert(cap.nb_len[0] <= 1472 && cap.nb_len[1] <= 1472);
        /* Decrypt both fragments via downstream handler and verify exact reassembly */
        lwac_nb_handle_data(&app, cap.nb_buf[0], cap.nb_len[0]);
        lwac_nb_handle_data(&app, cap.nb_buf[1], cap.nb_len[1]);
        assert(cap.sb_cnt == 2);
        assert(cap.sb_len[0] == 30 + 1024 && cap.sb_len[1] == 6 + (1460 - 1024));
        assert(memcmp(cap.sb_buf[0] + 30, pay, 1024) == 0);
        assert(memcmp(cap.sb_buf[1] + 6, pay + 1024, 1460 - 1024) == 0);
    }

    printf("PASS test_data_tunnel\n");
}

struct pmtu_sim {
    int nb_cnt;
    uint8_t nb_buf[16][2048];
    size_t nb_len[16];
    size_t emsg_above;
};

static int pmtu_nb_send(void *ctx, int is_data, const uint8_t *buf, size_t len)
{
    struct pmtu_sim *s = ctx;
    if (!is_data || (len == 12 && buf[0] == 0x30 && lw_be16(buf + 4) == 0))
        return 0;
    if (s->nb_cnt < 16 && len <= 2048) {
        memcpy(s->nb_buf[s->nb_cnt], buf, len);
        s->nb_len[s->nb_cnt] = len;
    }
    s->nb_cnt++;
    if (s->emsg_above && len > s->emsg_above)
        return -2;
    return 0;
}

static void pmtu_init_app(struct lwac_app *app, struct pmtu_sim *sim)
{
    size_t i;
    static const uint8_t ap_mac[6] = { 0x24, 0x79, 0x2a, 0x3d, 0x0d, 0x70 };
    memset(app, 0, sizeof(*app));
    memset(sim, 0, sizeof(*sim));
    app->test_nb_send = pmtu_nb_send;
    app->test_ctx = sim;
    app->nb.enabled = 1;
    app->nb.online = 1;
    app->nb.keyed = 1;
    app->nb.fd_ctrl = -1;
    app->nb.fd_data = -1;
    app->nb.path_mtu = LWAC_PMTU_MAX;
    app->sb.disc_req_len = app->sb.join_req_len = 64;
    memcpy(app->nb.ap_mac, ap_mac, 6);
    for (i = 0; i < 16; i++) {
        app->nb.keys.mic_key[i] = (uint8_t)(0x40 + i);
        app->nb.keys.data_iv[i] = (uint8_t)(0x80 + i);
    }
}

static void pmtu_echo_last(struct lwac_app *app, struct pmtu_sim *sim)
{
    uint8_t echo[2048];
    int idx = sim->nb_cnt - 1;
    assert(idx >= 0 && idx < 16);
    memcpy(echo, sim->nb_buf[idx], sim->nb_len[idx]);
    lw_put_be16(echo + 4, LWAC_DATA_PMTU_ECHO);
    lwac_nb_handle_data(app, echo, sim->nb_len[idx]);
}

static void test_pmtu_discovery(void)
{
    /* 1. 1500 B LAN fast path: 1 probe -> converge + 16 B confirmation */
    {
        struct lwac_app app;
        struct pmtu_sim sim;
        pmtu_init_app(&app, &sim);
        lwac_nb_pmtu_start(&app, 1000);
        assert(sim.nb_cnt == 1 && sim.nb_len[0] == 1472);
        assert(sim.nb_buf[0][0] == 0x30 && lw_be16(sim.nb_buf[0] + 4) == LWAC_DATA_PMTU_PROBE);
        pmtu_echo_last(&app, &sim);
        assert(app.nb.path_mtu == 1500 && app.nb.pmtu_state == 0);
        assert(sim.nb_cnt == 2 && sim.nb_len[1] == 16 && lw_be16(sim.nb_buf[1] + 14) == 1500);
    }

    /* 2. 1420 B blackhole path: binary search converges to 1416; both plain and encrypted 1400 B split */
    {
        struct lwac_app app;
        struct pmtu_sim sim;
        uint8_t pay[1400], raw[2048];
        int step;
        pmtu_init_app(&app, &sim);
        lwac_nb_pmtu_start(&app, 1000);
        for (step = 0; step < 32 && app.nb.pmtu_state != 0; step++) {
            size_t len = sim.nb_len[sim.nb_cnt - 1];
            if (len <= 1392) {
                pmtu_echo_last(&app, &sim);
            } else {
                lwac_nb_tick(&app, app.nb.pmtu_sent_ms + 250);
            }
        }
        assert(app.nb.pmtu_state == 0 && app.nb.path_mtu == 1416);
        assert(sim.nb_len[sim.nb_cnt - 1] == 16 && lw_be16(sim.nb_buf[sim.nb_cnt - 1] + 14) == 1416);

        memset(pay, 0x33, sizeof(pay));
        memcpy(pay, "\xaa\xaa\x03\x00\x00\x00\x08\x00", 8);
        make_d11_data(raw, 0x00, 0, 0x0002, 0x08, 0x01, pay, 1400);

        app.nb.tun_enc = 0;
        sim.nb_cnt = 0;
        lwac_nb_relay_data_up(&app, raw, 30 + 1400);
        assert(sim.nb_cnt == 2);
        assert((sim.nb_buf[0][0] & 0x03) == 0x02 && (sim.nb_buf[1][0] & 0x03) == 0x01);
        assert(sim.nb_len[0] <= 1392 && sim.nb_len[1] <= 1392);

        app.nb.tun_enc = 1;
        sim.nb_cnt = 0;
        lwac_nb_relay_data_up(&app, raw, 30 + 1400);
        assert(sim.nb_cnt == 2);
        assert((sim.nb_buf[0][0] & 0x03) == 0x02 && (sim.nb_buf[1][0] & 0x03) == 0x01);
        assert(sim.nb_len[0] <= 1392 && sim.nb_len[1] <= 1392);
    }

    /* 3. Immediate EMSGSIZE converges without waiting for retry timer */
    {
        struct lwac_app app;
        struct pmtu_sim sim;
        int step;
        pmtu_init_app(&app, &sim);
        sim.emsg_above = 1352;
        lwac_nb_pmtu_start(&app, 1000);
        for (step = 0; step < 16 && app.nb.pmtu_state != 0; step++) {
            size_t len = sim.nb_len[sim.nb_cnt - 1];
            assert(len <= 1352);
            pmtu_echo_last(&app, &sim);
        }
        assert(app.nb.pmtu_state == 0 && app.nb.path_mtu >= 1368 && app.nb.path_mtu <= 1380);
    }

    /* 4. Oversized afmod.ko 2-frag pair on 1280 B path is buffered, reassembled, and re-split */
    {
        struct lwac_app app;
        struct pmtu_sim sim;
        uint8_t pay[1460], f1[2048], f2[256];
        pmtu_init_app(&app, &sim);
        app.nb.path_mtu = 1280;
        app.nb.tun_enc = 1;
        memset(pay, 0x55, sizeof(pay));
        memcpy(pay, "\xaa\xaa\x03\x00\x00\x00\x08\x00", 8);
        /* afmod.ko Frag 1: 24B d11 + 1420B = 1450B total; Frag 2: 6B hdr + 40B */
        make_d11_data(f1, 0x02, 7, 0x0002, 0x08, 0x01, pay, 1420);
        f2[0] = 0x01; f2[1] = 7;
        lw_put_be16(f2 + 2, 40);
        lw_put_be16(f2 + 4, 0x0002);
        memcpy(f2 + 6, pay + 1420, 40);
        lwac_nb_relay_data_up(&app, f1, 30 + 1420);
        assert(sim.nb_cnt == 0 && app.nb.up_f1_fid == 7);
        lwac_nb_relay_data_up(&app, f2, 6 + 40);
        assert(sim.nb_cnt == 2 && app.nb.up_f1_fid == 0);
        assert((sim.nb_buf[0][0] & 0x03) == 0x02 && (sim.nb_buf[1][0] & 0x03) == 0x01);
        assert(sim.nb_len[0] <= 1252 && sim.nb_len[1] <= 1252);
    }

    /* 5. Mid-session shrink: 1500 -> 1300 on verify failure */
    {
        struct lwac_app app;
        struct pmtu_sim sim;
        int step;
        pmtu_init_app(&app, &sim);
        lwac_nb_pmtu_start(&app, 1000);
        pmtu_echo_last(&app, &sim);
        assert(app.nb.path_mtu == 1500 && app.nb.pmtu_state == 0);

        lwac_nb_tick(&app, app.nb.pmtu_next_ms);
        assert(app.nb.pmtu_state == 2);
        for (step = 0; step < 32 && app.nb.pmtu_state != 0; step++) {
            size_t len = sim.nb_len[sim.nb_cnt - 1];
            if (len <= 1272)
                pmtu_echo_last(&app, &sim);
            else
                lwac_nb_tick(&app, app.nb.pmtu_sent_ms + 250);
        }
        assert(app.nb.pmtu_state == 0 && app.nb.path_mtu == 1296);
    }

    /* 6. Older controller (never echoes): stops probing and keeps 1500 */
    {
        struct lwac_app app;
        struct pmtu_sim sim;
        int step;
        pmtu_init_app(&app, &sim);
        lwac_nb_pmtu_start(&app, 1000);
        for (step = 0; step < 12 && app.nb.pmtu_state != 0; step++)
            lwac_nb_tick(&app, app.nb.pmtu_sent_ms + 250);
        assert(app.nb.pmtu_state == 0 && app.nb.path_mtu == 1500 && app.nb.pmtu_next_ms == 0);
    }

    printf("PASS test_pmtu_discovery\n");
}

int main(void)
{
    test_lwapp_join();
    test_lwapp_ccm();
    test_sae_vectors();
    test_sae_repeat();
    test_framing_and_cache();
    test_ft_vectors();
    test_admission();
    test_replay();
    test_store();
    test_ft_roam();
    test_ft_own_keys();
    test_ft_peer_sync();
    test_ft_pmkr1_sz_interop();
    test_sae_pmksa_cache();
    test_group_keys();
    test_e2e_proxy_and_offline();
    test_offline_first_online();
    test_replay_key_order();
    test_hand_over();
    test_join_again();
    test_controller_stops();
    test_rest_of_setup();
    test_without_file();
    test_many_networks();
    test_gap();
    test_pass_turn();
    test_replaced_network();
    test_channels();
    test_radar();
    test_unleashed_2007();
    test_unleashed_20019();
    test_times();
    test_many_passwords();
    test_data_tunnel();
    test_pmtu_discovery();
    test_refusals(); /* last: the log goes to a file */
    printf("ALL LWAC UNIT TESTS PASSED\n");
    return 0;
}
