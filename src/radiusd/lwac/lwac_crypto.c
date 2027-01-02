// SPDX-License-Identifier: MIT
/*
 * lwac_crypto.c - LWAPP PSK/CCM, WPA2-PSK, and WPA3-SAE (P-256) crypto for lwac.
 * Reuses hostapd's linked crypto_wolfssl.c primitives so the binary growth stays tiny.
 */
#include "utils/includes.h"
#include "utils/common.h"
#include "crypto/aes.h"
#include "crypto/aes_wrap.h"
#include "crypto/crypto.h"
#include "crypto/sha1.h"
#include "crypto/sha256.h"

#include "lwac.h"

#ifndef CONFIG_ECC
#error "lwac_crypto.c requires CONFIG_ECC (NEED_ECC=y) for P-256 SAE"
#endif

/* ---- Misc ---- */

void lwac_sha256(const uint8_t *buf, size_t len, uint8_t out[32])
{
    const u8 *addr[1] = { buf };
    size_t alen[1] = { len };
    sha256_vector(1, addr, alen, out);
}

/* ---- AES-128 ECB single block ---- */

int lwac_aes_ecb_enc16(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
    void *ctx = aes_encrypt_init(key, 16);
    int r;
    if (!ctx)
        return -1;
    r = aes_encrypt(ctx, in, out);
    aes_encrypt_deinit(ctx);
    return r;
}

int lwac_aes_ecb_dec16(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
    void *ctx = aes_decrypt_init(key, 16);
    int r;
    if (!ctx)
        return -1;
    r = aes_decrypt(ctx, in, out);
    aes_decrypt_deinit(ctx);
    return r;
}

int lwac_aes_cbc_encrypt(const uint8_t key[16], const uint8_t iv[16], const uint8_t *in, size_t len, uint8_t *out)
{
    void *ctx;
    uint8_t prev[16], blk[16];
    size_t off, i;
    if (len == 0 || (len & 15) != 0)
        return -1;
    ctx = aes_encrypt_init(key, 16);
    if (!ctx)
        return -1;
    memcpy(prev, iv, 16);
    for (off = 0; off < len; off += 16) {
        for (i = 0; i < 16; i++)
            blk[i] = (uint8_t)(in[off + i] ^ prev[i]);
        if (aes_encrypt(ctx, blk, out + off) != 0) {
            aes_encrypt_deinit(ctx);
            forced_memzero(prev, sizeof(prev));
            forced_memzero(blk, sizeof(blk));
            return -1;
        }
        memcpy(prev, out + off, 16);
    }
    aes_encrypt_deinit(ctx);
    forced_memzero(prev, sizeof(prev));
    forced_memzero(blk, sizeof(blk));
    return 0;
}

int lwac_aes_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16], const uint8_t *in, size_t len, uint8_t *out)
{
    void *ctx;
    uint8_t prev[16], ct[16], blk[16];
    size_t off, i;
    if (len == 0 || (len & 15) != 0)
        return -1;
    ctx = aes_decrypt_init(key, 16);
    if (!ctx)
        return -1;
    memcpy(prev, iv, 16);
    for (off = 0; off < len; off += 16) {
        memcpy(ct, in + off, 16);
        if (aes_decrypt(ctx, ct, blk) != 0) {
            aes_decrypt_deinit(ctx);
            forced_memzero(prev, sizeof(prev));
            forced_memzero(ct, sizeof(ct));
            forced_memzero(blk, sizeof(blk));
            return -1;
        }
        for (i = 0; i < 16; i++)
            out[off + i] = (uint8_t)(blk[i] ^ prev[i]);
        memcpy(prev, ct, 16);
    }
    aes_decrypt_deinit(ctx);
    forced_memzero(prev, sizeof(prev));
    forced_memzero(ct, sizeof(ct));
    forced_memzero(blk, sizeof(blk));
    return 0;
}

/* ---- AES-CMAC-128 & AES Key Wrap ---- */

int lwac_aes_cmac128(const uint8_t key[16], const uint8_t *msg, size_t len, uint8_t out[16])
{
    return omac1_aes_128(key, msg, len, out);
}

int lwac_aes_key_wrap(const uint8_t kek[16], const uint8_t *plain, size_t plain_len, uint8_t *out)
{
    if (plain_len == 0 || (plain_len % 8) != 0)
        return -1;
    return aes_wrap(kek, 16, (int)(plain_len / 8), plain, out);
}

/* ---- RFC 3610 AES-CCM (L = 2, nonce_len = 13, tag_len = 12 or 8) over aes_encrypt ---- */

static void ccm_xor_block(uint8_t dst[16], const uint8_t src[16], size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        dst[i] ^= src[i];
}

static int ccm_cbc_mac(void *ctx, const uint8_t nonce[13],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *plain, size_t plain_len,
                       size_t tag_len, uint8_t t_full[16])
{
    uint8_t b[16], x[16];
    size_t off;
    memset(x, 0, 16);
    /* B0: flags = (aad ? 0x40 : 0) | (((M-2)/2) << 3) | (L-1), L=2 -> (L-1)=1 */
    b[0] = (uint8_t)((aad_len > 0 ? 0x40 : 0x00) | (((tag_len - 2) / 2) << 3) | 1);
    memcpy(b + 1, nonce, 13);
    b[14] = (uint8_t)((plain_len >> 8) & 0xff);
    b[15] = (uint8_t)(plain_len & 0xff);
    if (aes_encrypt(ctx, b, x) != 0)
        return -1;

    if (aad_len > 0) {
        size_t first;
        if (aad_len >= 0xff00)
            return -1;
        memset(b, 0, 16);
        b[0] = (uint8_t)((aad_len >> 8) & 0xff);
        b[1] = (uint8_t)(aad_len & 0xff);
        first = aad_len < 14 ? aad_len : 14;
        memcpy(b + 2, aad, first);
        ccm_xor_block(x, b, 16);
        if (aes_encrypt(ctx, x, x) != 0)
            return -1;
        for (off = first; off < aad_len; off += 16) {
            size_t chunk = aad_len - off;
            if (chunk > 16) chunk = 16;
            ccm_xor_block(x, aad + off, chunk);
            if (aes_encrypt(ctx, x, x) != 0)
                return -1;
        }
    }

    for (off = 0; off < plain_len; off += 16) {
        size_t chunk = plain_len - off;
        if (chunk > 16) chunk = 16;
        ccm_xor_block(x, plain + off, chunk);
        if (aes_encrypt(ctx, x, x) != 0)
            return -1;
    }
    memcpy(t_full, x, 16);
    forced_memzero(b, sizeof(b));
    forced_memzero(x, sizeof(x));
    return 0;
}

static int ccm_ctr_crypt(void *ctx, const uint8_t nonce[13], uint16_t start_ctr,
                         const uint8_t *in, size_t len, uint8_t *out)
{
    uint8_t a[16], s[16];
    size_t off, i;
    uint16_t ctr = start_ctr;
    a[0] = 1; /* L - 1 = 1 */
    memcpy(a + 1, nonce, 13);
    for (off = 0; off < len; off += 16) {
        size_t chunk = len - off;
        if (chunk > 16) chunk = 16;
        a[14] = (uint8_t)(ctr >> 8);
        a[15] = (uint8_t)(ctr & 0xff);
        ctr++;
        if (aes_encrypt(ctx, a, s) != 0)
            return -1;
        for (i = 0; i < chunk; i++)
            out[off + i] = (uint8_t)(in[off + i] ^ s[i]);
    }
    forced_memzero(a, sizeof(a));
    forced_memzero(s, sizeof(s));
    return 0;
}

int lwac_aes_ccm_encrypt(const uint8_t key[16], const uint8_t nonce[13],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *plain, size_t plain_len,
                         uint8_t *out, size_t tag_len)
{
    void *ctx;
    uint8_t t[16], s0[16], a0[16];
    size_t i;
    if (plain_len > 0xffff || (tag_len != 8 && tag_len != 12 && tag_len != 16))
        return -1;
    ctx = aes_encrypt_init(key, 16);
    if (!ctx)
        return -1;
    if (ccm_cbc_mac(ctx, nonce, aad, aad_len, plain, plain_len, tag_len, t) != 0)
        goto fail;
    if (ccm_ctr_crypt(ctx, nonce, 1, plain, plain_len, out) != 0)
        goto fail;
    a0[0] = 1;
    memcpy(a0 + 1, nonce, 13);
    a0[14] = 0; a0[15] = 0;
    if (aes_encrypt(ctx, a0, s0) != 0)
        goto fail;
    for (i = 0; i < tag_len; i++)
        out[plain_len + i] = (uint8_t)(t[i] ^ s0[i]);
    aes_encrypt_deinit(ctx);
    forced_memzero(t, sizeof(t));
    forced_memzero(s0, sizeof(s0));
    return 0;
fail:
    aes_encrypt_deinit(ctx);
    return -1;
}

int lwac_aes_ccm_decrypt(const uint8_t key[16], const uint8_t nonce[13],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *cipher, size_t cipher_len,
                         uint8_t *plain, size_t tag_len)
{
    void *ctx;
    uint8_t t[16], s0[16], a0[16], got_tag[16];
    size_t body_len, i;
    if (cipher_len < tag_len || (tag_len != 8 && tag_len != 12 && tag_len != 16))
        return -1;
    body_len = cipher_len - tag_len;
    if (body_len > 0xffff)
        return -1;
    ctx = aes_encrypt_init(key, 16);
    if (!ctx)
        return -1;
    if (ccm_ctr_crypt(ctx, nonce, 1, cipher, body_len, plain) != 0)
        goto fail;
    if (ccm_cbc_mac(ctx, nonce, aad, aad_len, plain, body_len, tag_len, t) != 0)
        goto fail;
    a0[0] = 1;
    memcpy(a0 + 1, nonce, 13);
    a0[14] = 0; a0[15] = 0;
    if (aes_encrypt(ctx, a0, s0) != 0)
        goto fail;
    for (i = 0; i < tag_len; i++)
        got_tag[i] = (uint8_t)(cipher[body_len + i] ^ s0[i]);
    aes_encrypt_deinit(ctx);
    if (os_memcmp_const(got_tag, t, tag_len) != 0) {
        forced_memzero(plain, body_len);
        return -1;
    }
    return 0;
fail:
    aes_encrypt_deinit(ctx);
    return -1;
}

/* ---- LWAPP auto-PSK wrap/unwrap (sec_info) ---- */

static const char *const k_autopsk_names[7] = {
    "", "TYL", "TedK", "MingS", "ChungY", "TSJ", "JerryY"
};

static int autopsk_derive_kek(const uint8_t idx[6], uint8_t kek[16])
{
    uint8_t mat[40];
    size_t len = 0;
    int i;
    for (i = 0; i < 6; i++) {
        size_t nl;
        if (idx[i] < 1 || idx[i] > 6)
            return -1;
        nl = strlen(k_autopsk_names[idx[i]]);
        memcpy(mat + len, k_autopsk_names[idx[i]], nl);
        len += nl;
    }
    if (len < 16)
        return -1;
    memcpy(kek, mat, 16);
    return 0;
}

int lwac_auto_psk_generate(uint8_t psk[32], uint8_t sec_info[38])
{
    uint8_t kek[16], r[6];
    int i;
    lwac_rand(psk, 32);
    lwac_rand(r, 6);
    for (i = 0; i < 6; i++)
        sec_info[i] = (uint8_t)((r[i] % 6) + 1);
    if (autopsk_derive_kek(sec_info, kek) != 0)
        return -1;
    if (lwac_aes_ecb_enc16(kek, psk, sec_info + 6) != 0 ||
        lwac_aes_ecb_enc16(kek, psk + 16, sec_info + 22) != 0)
        return -1;
    return 0;
}

int lwac_auto_psk_recover(const uint8_t *sec_info, size_t len, uint8_t psk[32])
{
    uint8_t kek[16];
    if (len < 38)
        return -1;
    if (autopsk_derive_kek(sec_info, kek) != 0)
        return -1;
    if (lwac_aes_ecb_dec16(kek, sec_info + 6, psk) != 0 ||
        lwac_aes_ecb_dec16(kek, sec_info + 22, psk + 16) != 0)
        return -1;
    return 0;
}

/* ---- LWAPP key schedule (PRF-HMAC-SHA1, matching LwappCrypto.cs) ---- */

static void lwapp_prf_sha1(const uint8_t *key, size_t klen,
                           const char *label, const uint8_t *seed, size_t slen,
                           uint8_t *out, size_t out_len)
{
    uint8_t buf[128], dig[20];
    size_t llen = strlen(label), off = 0;
    uint8_t ctr = 0;
    if (llen + 1 + slen + 1 > sizeof(buf))
        return;
    memcpy(buf, label, llen);
    buf[llen] = 0;
    memcpy(buf + llen + 1, seed, slen);
    while (off < out_len) {
        size_t take = out_len - off;
        if (take > 20) take = 20;
        buf[llen + 1 + slen] = ctr++;
        hmac_sha1(key, klen, buf, llen + 1 + slen + 1, dig);
        memcpy(out + off, dig, take);
        off += take;
    }
    forced_memzero(dig, sizeof(dig));
}

static void fmt_mac_pair(const uint8_t ap_mac[6], const uint8_t ac_mac[6], uint8_t out[34])
{
    char tmp[36];
    snprintf(tmp, sizeof(tmp), "%02x:%02x:%02x:%02x:%02x:%02x%02x:%02x:%02x:%02x:%02x:%02x",
             ap_mac[0], ap_mac[1], ap_mac[2], ap_mac[3], ap_mac[4], ap_mac[5],
             ac_mac[0], ac_mac[1], ac_mac[2], ac_mac[3], ac_mac[4], ac_mac[5]);
    memcpy(out, tmp, 34);
}

int lwac_compute_rk0(const uint8_t *psk, size_t psk_len, const uint8_t sid[4],
                     const uint8_t ap_mac[6], const uint8_t ac_mac[6], uint8_t rk0[32])
{
    uint8_t seed[38];
    memcpy(seed, sid, 4);
    fmt_mac_pair(ap_mac, ac_mac, seed + 4);
    lwapp_prf_sha1(psk, psk_len, "LWAPP PSK Top K0", seed, sizeof(seed), rk0, 32);
    return 0;
}

int lwac_derive_session_keys(const uint8_t *top_key, size_t top_len, const uint8_t sid[4],
                             const uint8_t ap_mac[6], const uint8_t ac_mac[6],
                             const uint8_t anonce_raw[16], const uint8_t xnonce_raw[16],
                             const uint8_t wnonce_wire[16], struct lwac_keys *out)
{
    uint8_t rk0[32], wnonce_raw[16], mat[32], mac_pair[34], psk_sk[64];
    int i;
    lwac_compute_rk0(top_key, top_len, sid, ap_mac, ac_mac, rk0);
    if (lwac_aes_ecb_dec16(rk0, wnonce_wire, wnonce_raw) != 0)
        return -1;
    memcpy(mat, wnonce_raw, 16);
    for (i = 0; i < 16; i++)
        mat[16 + i] = (uint8_t)(anonce_raw[i] ^ xnonce_raw[i]);
    fmt_mac_pair(ap_mac, ac_mac, mac_pair);
    lwapp_prf_sha1(mat, 32, "LWAPP Key Generation", mac_pair, 34, psk_sk, 64);
    memcpy(out->mic_key, psk_sk + 16, 16);
    memcpy(out->ccm_nonce, psk_sk + 48, LWAC_CCM_NONCE_LEN);
    memcpy(out->data_iv, psk_sk + 48, 16);
    memcpy(out->rekey_key, psk_sk + 32, 32);
    forced_memzero(rk0, sizeof(rk0));
    forced_memzero(mat, sizeof(mat));
    forced_memzero(psk_sk, sizeof(psk_sk));
    return 0;
}

/* Append PSK-MIC element (type 109, len 21: [0x02][16B CMAC][4 zero bytes]) and update LWAPP/ctrl lengths.
 * Coverage matches LwappAccessController.AppendPskMic byte-exact: AES-CMAC over datagram[6..] with seq (offset 7)
 * and the 20-byte MIC value zeroed. The 6-byte LWAPP header is excluded. */
int lwac_append_psk_mic(uint8_t *buf, size_t len, size_t cap, const uint8_t mic_key[16], size_t *out_len)
{
    size_t el_len = 21, total = len + 3 + el_len;
    uint8_t mic[16], saved_seq;
    if (len < LWAC_CTRL_HDR_LEN || total > cap)
        return -1;
    buf[len] = LWAPP_EL_PSK_MIC;
    lw_put_be16(buf + len + 1, (uint16_t)el_len);
    buf[len + 3] = 0x02; /* AES-CMAC */
    memset(buf + len + 4, 0, 20);
    lw_put_be16(buf + 2, (uint16_t)(total - 6));
    lw_put_be16(buf + 8, (uint16_t)(total - LWAC_CTRL_HDR_LEN));
    saved_seq = buf[7];
    buf[7] = 0;
    if (lwac_aes_cmac128(mic_key, buf + 6, total - 6, mic) != 0) {
        buf[7] = saved_seq;
        return -1;
    }
    buf[7] = saved_seq;
    memcpy(buf + len + 4, mic, 16);
    *out_len = total;
    return 0;
}

static int find_psk_mic_offset(const uint8_t *dgram, size_t len, size_t *off_out, size_t *elen_out)
{
    size_t p = LWAC_CTRL_HDR_LEN;
    while (p + 3 <= len) {
        uint8_t t = dgram[p];
        uint16_t el = lw_be16(dgram + p + 1);
        if (p + 3 + el > len)
            return 0;
        if (t == LWAPP_EL_PSK_MIC && el >= 17) {
            *off_out = p + 3;
            *elen_out = el;
            return 1;
        }
        p += 3 + el;
    }
    return 0;
}

int lwac_verify_psk_mic(const uint8_t *dgram, size_t len, const uint8_t mic_key[16])
{
    size_t off = 0, elen = 0;
    uint8_t copy[2048], mic[16];
    if (len < LWAC_CTRL_HDR_LEN || len > sizeof(copy) || !find_psk_mic_offset(dgram, len, &off, &elen))
        return 0;
    if (dgram[off] != 0x02 || elen < 17)
        return 0;
    memcpy(copy, dgram, len);
    copy[7] = 0; /* zero sequence number */
    memset(copy + off + 1, 0, elen - 1);
    if (lwac_aes_cmac128(mic_key, copy + 6, len - 6, mic) != 0)
        return 0;
    return os_memcmp_const(mic, dgram + off + 1, 16) == 0;
}

/* ---- WPA2-PSK / WPA3-SAE EAPOL helpers (matching ZdWpaAuthenticator.cs) ---- */

int lwac_wpa_pmk(const char *pass, const uint8_t *ssid, size_t ssid_len, uint8_t pmk[32])
{
    return pbkdf2_sha1(pass, ssid, ssid_len, 4096, pmk, 32);
}

static void write_ordered(const uint8_t *a, const uint8_t *b, size_t n, uint8_t *out)
{
    if (memcmp(a, b, n) < 0) {
        memcpy(out, a, n);
        memcpy(out + n, b, n);
    } else {
        memcpy(out, b, n);
        memcpy(out + n, a, n);
    }
}

int lwac_wpa_ptk(enum lwac_akm akm, const uint8_t pmk[32],
                 const uint8_t bssid[6], const uint8_t sta[6],
                 const uint8_t anonce[32], const uint8_t snonce[32],
                 uint8_t kck[16], uint8_t kek[16], uint8_t tk[16])
{
    uint8_t ctx[12 + 64], ptk[64];
    write_ordered(bssid, sta, 6, ctx);
    write_ordered(anonce, snonce, 32, ctx + 12);

    if (akm == LWAC_AKM_PSK) {
        lwapp_prf_sha1(pmk, 32, "Pairwise key expansion", ctx, sizeof(ctx), ptk, 48);
    } else {
        /* IEEE 802.11 KDF-SHA256-384 (counter LE16 from 1, length LE16 = 384 bits) */
        static const char label[] = "Pairwise key expansion";
        uint8_t buf[2 + 22 + sizeof(ctx) + 2];
        size_t off = 0, llen = 22;
        uint16_t ctr = 1;
        while (off < 48) {
            lw_put_le16(buf, ctr++);
            memcpy(buf + 2, label, llen);
            memcpy(buf + 2 + llen, ctx, sizeof(ctx));
            lw_put_le16(buf + 2 + llen + sizeof(ctx), 384);
            hmac_sha256(pmk, 32, buf, sizeof(buf), ptk + off);
            off += 32;
        }
    }
    memcpy(kck, ptk, 16);
    memcpy(kek, ptk + 16, 16);
    memcpy(tk, ptk + 32, 16);
    forced_memzero(ptk, sizeof(ptk));
    return 0;
}

/* The 802.11 KDF with HMAC-SHA-256: counter LE16 from 1, label, context, length in bits LE16 */
static void ft_kdf(const uint8_t key[32], const char *label, const uint8_t *ctx, size_t ctx_len, uint8_t *out, size_t len)
{
    uint8_t buf[2 + 8 + 128 + 2], dig[32];
    size_t llen = strlen(label), off;
    uint16_t ctr = 1;
    for (off = 0; off < len; off += 32) {
        lw_put_le16(buf, ctr++);
        memcpy(buf + 2, label, llen);
        memcpy(buf + 2 + llen, ctx, ctx_len);
        lw_put_le16(buf + 2 + llen + ctx_len, (uint16_t)(len * 8));
        hmac_sha256(key, 32, buf, 2 + llen + ctx_len + 2, dig);
        memcpy(out + off, dig, len - off < 32 ? len - off : 32);
    }
}

/* PMKR1Name = Truncate-128(SHA-256("FT-R1N" || PMKR0Name || R1KH-ID || S1KH-ID)) */
void lwac_ft_r1_name(const uint8_t r0_name[16], const uint8_t r1kh[6], const uint8_t sta[6], uint8_t out[16])
{
    uint8_t ctx[34], h[32];
    memcpy(ctx, "FT-R1N", 6);
    memcpy(ctx + 6, r0_name, 16);
    memcpy(ctx + 22, r1kh, 6);
    memcpy(ctx + 28, sta, 6);
    lwac_sha256(ctx, sizeof(ctx), h);
    memcpy(out, h, 16);
}

/* 802.11r (ZdFtKeys.cs): PMKR0Name, PMK-R1 and PMKR1Name from the key the hierarchy starts from */
int lwac_ft_r1(const uint8_t xxkey[32], const uint8_t *ssid, size_t ssid_len, const uint8_t mdid[2],
               const uint8_t *r0kh, size_t r0kh_len, const uint8_t r1kh[6], const uint8_t sta[6],
               uint8_t r0_name[16], uint8_t r1[32], uint8_t r1_name[16])
{
    uint8_t ctx[128], r0[48], h[32];
    size_t n = 0;
    if (ssid_len == 0 || ssid_len > 32 || r0kh_len == 0 || r0kh_len > 48)
        return -1;
    ctx[n++] = (uint8_t)ssid_len;
    memcpy(ctx + n, ssid, ssid_len); n += ssid_len;
    memcpy(ctx + n, mdid, 2); n += 2;
    ctx[n++] = (uint8_t)r0kh_len;
    memcpy(ctx + n, r0kh, r0kh_len); n += r0kh_len;
    memcpy(ctx + n, sta, 6); n += 6;
    ft_kdf(xxkey, "FT-R0", ctx, n, r0, 48);
    memcpy(ctx, "FT-R0N", 6);
    memcpy(ctx + 6, r0 + 32, 16);
    lwac_sha256(ctx, 22, h);
    memcpy(r0_name, h, 16);
    memcpy(ctx, "FT-R1N", 6);
    memcpy(ctx + 6, h, 16);
    memcpy(ctx + 22, r1kh, 6);
    memcpy(ctx + 28, sta, 6);
    lwac_sha256(ctx, 34, h);
    memcpy(r1_name, h, 16);
    ft_kdf(r0, "FT-R1", ctx + 22, 12, r1, 32);     /* R1KH-ID, S1KH-ID */
    forced_memzero(r0, sizeof(r0));
    forced_memzero(ctx, sizeof(ctx));
    return 0;
}

/* The PTK of a first association and of a fast transition alike */
void lwac_ft_ptk_of_r1(const uint8_t r1[32], const uint8_t bssid[6], const uint8_t sta[6],
                       const uint8_t anonce[32], const uint8_t snonce[32],
                       uint8_t kck[16], uint8_t kek[16], uint8_t tk[16])
{
    uint8_t ctx[76], ptk[48];
    memcpy(ctx, snonce, 32);
    memcpy(ctx + 32, anonce, 32);
    memcpy(ctx + 64, bssid, 6);
    memcpy(ctx + 70, sta, 6);
    ft_kdf(r1, "FT-PTK", ctx, 76, ptk, 48);
    memcpy(kck, ptk, 16);
    memcpy(kek, ptk + 16, 16);
    memcpy(tk, ptk + 32, 16);
    forced_memzero(ptk, sizeof(ptk));
}

int lwac_ft_ptk(const uint8_t xxkey[32], const uint8_t *ssid, size_t ssid_len, const uint8_t mdid[2],
                const uint8_t *r0kh, size_t r0kh_len, const uint8_t r1kh[6], const uint8_t bssid[6], const uint8_t sta[6],
                const uint8_t anonce[32], const uint8_t snonce[32],
                uint8_t kck[16], uint8_t kek[16], uint8_t tk[16], uint8_t r1_name[16])
{
    uint8_t r0_name[16], r1[32];
    if (lwac_ft_r1(xxkey, ssid, ssid_len, mdid, r0kh, r0kh_len, r1kh, sta, r0_name, r1, r1_name) != 0)
        return -1;
    lwac_ft_ptk_of_r1(r1, bssid, sta, anonce, snonce, kck, kek, tk);
    forced_memzero(r1, sizeof(r1));
    return 0;
}

/* The MIC of an FT element, whose own MIC field counts as zero. seq: 5 in the Reassociation Request, 6 in the Response. */
int lwac_ft_mic(const uint8_t kck[16], const uint8_t sta[6], const uint8_t bssid[6], uint8_t seq,
                const uint8_t *rsne, size_t rsne_len, const uint8_t *mde, size_t mde_len,
                const uint8_t *fte, size_t fte_len, const uint8_t *rsnxe, size_t rsnxe_len, uint8_t out[16])
{
    uint8_t m[13 + 4 * 257];
    size_t n = 13;
    if (fte_len < 84 || rsne_len > 257 || mde_len > 257 || fte_len > 257 || rsnxe_len > 257)
        return -1;
    memcpy(m, sta, 6);
    memcpy(m + 6, bssid, 6);
    m[12] = seq;
    if (rsne_len) memcpy(m + n, rsne, rsne_len);
    n += rsne_len;
    if (mde_len) memcpy(m + n, mde, mde_len);
    n += mde_len;
    memcpy(m + n, fte, fte_len);
    memset(m + n + 4, 0, 16);
    n += fte_len;
    if (rsnxe_len) memcpy(m + n, rsnxe, rsnxe_len);
    n += rsnxe_len;
    return lwac_aes_cmac128(kck, m, n, out);
}

/* The group key the AP makes for one VLAN (ZdVlanKeys.Gtk) */
void lwac_vlan_gtk(const uint8_t master[32], const uint8_t nonce[32], const uint8_t vlan_key[32],
                   const uint8_t bssid[6], uint16_t vlan, uint8_t gtk[16])
{
    char label[24];
    uint8_t k[32], ctx[38];
    snprintf(label, sizeof(label), "GMK for VLAN %u", (unsigned int)vlan);
    lwapp_prf_sha1(master, 32, label, vlan_key, 32, k, 32);
    memcpy(ctx, bssid, 6);
    memcpy(ctx + 6, nonce, 32);
    lwapp_prf_sha1(k, 32, "Group key expansion", ctx, sizeof(ctx), gtk, 16);
    forced_memzero(k, sizeof(k));
}

int lwac_wpa_eapol_mic(enum lwac_akm akm, const uint8_t kck[16],
                       const uint8_t *eapol, size_t len, uint8_t out[16])
{
    uint8_t copy[512], dig[20];
    if (len < 99 || len > sizeof(copy))
        return -1;
    memcpy(copy, eapol, len);
    memset(copy + 81, 0, 16);
    if (akm == LWAC_AKM_PSK) {
        hmac_sha1(kck, 16, copy, len, dig);
        memcpy(out, dig, 16);
        return 0;
    }
    return lwac_aes_cmac128(kck, copy, len, out);
}

/* ---- WPA3-SAE Group 19 / NIST P-256 (matching ZdSaeCrypto.cs byte-for-byte) ---- */

/* KDF-SHA256-bits (IEEE 802.11-2020 §12.7.1.7.2) */
static void sae_kdf_256(const uint8_t key[32], const char *label,
                        const uint8_t *ctx, size_t ctx_len, uint8_t *out, size_t out_len)
{
    uint8_t buf[160], dig[32];
    size_t llen = strlen(label), off = 0;
    uint16_t ctr = 1, bits = (uint16_t)(out_len * 8);
    if (2 + llen + ctx_len + 2 > sizeof(buf))
        return;
    memcpy(buf + 2, label, llen);
    memcpy(buf + 2 + llen, ctx, ctx_len);
    lw_put_le16(buf + 2 + llen + ctx_len, bits);
    while (off < out_len) {
        size_t take = out_len - off;
        if (take > 32) take = 32;
        lw_put_le16(buf, ctr++);
        hmac_sha256(key, 32, buf, 2 + llen + ctx_len + 2, dig);
        memcpy(out + off, dig, take);
        off += take;
    }
    forced_memzero(dig, sizeof(dig));
}

/* HKDF-Expand (RFC 5869) with SHA-256 */
static void sae_hkdf_expand(const uint8_t prk[32], const char *info, uint8_t *out, size_t out_len)
{
    uint8_t buf[32 + 64 + 1], t[32];
    size_t ilen = strlen(info), off = 0, tlen = 0;
    uint8_t ctr = 1;
    while (off < out_len) {
        size_t take = out_len - off;
        if (take > 32) take = 32;
        if (tlen)
            memcpy(buf, t, tlen);
        memcpy(buf + tlen, info, ilen);
        buf[tlen + ilen] = ctr++;
        hmac_sha256(prk, 32, buf, tlen + ilen + 1, t);
        memcpy(out + off, t, take);
        tlen = 32;
        off += take;
    }
    forced_memzero(t, sizeof(t));
}

static void sae_max_min_mac(const uint8_t a[6], const uint8_t b[6], uint8_t out[12])
{
    if (memcmp(a, b, 6) > 0) {
        memcpy(out, a, 6);
        memcpy(out + 6, b, 6);
    } else {
        memcpy(out, b, 6);
        memcpy(out + 6, a, 6);
    }
}

/* Modular sqrt for p == 3 (mod 4): y = a^((p+1)/4) mod p; returns 0 if square, -1 if not. */
static int bn_sqrt_p3m4(const struct crypto_bignum *a, const struct crypto_bignum *p,
                        struct crypto_bignum *y_out)
{
    struct crypto_bignum *one = crypto_bignum_init_uint(1);
    struct crypto_bignum *exp = crypto_bignum_init();
    struct crypto_bignum *chk = crypto_bignum_init();
    int rc = -1;
    if (!one || !exp || !chk)
        goto out;
    if (crypto_bignum_add(p, one, exp) != 0 ||
        crypto_bignum_rshift(exp, 2, exp) != 0 ||
        crypto_bignum_exptmod(a, exp, p, y_out) != 0 ||
        crypto_bignum_sqrmod(y_out, p, chk) != 0)
        goto out;
    if (crypto_bignum_cmp(chk, a) == 0)
        rc = 0;
out:
    crypto_bignum_deinit(one, 0);
    crypto_bignum_deinit(exp, 0);
    crypto_bignum_deinit(chk, 0);
    return rc;
}

static int bn_neg_mod(const struct crypto_bignum *a, const struct crypto_bignum *p,
                      struct crypto_bignum *out)
{
    if (crypto_bignum_is_zero(a)) {
        uint8_t z = 0;
        struct crypto_bignum *zb = crypto_bignum_init_set(&z, 1);
        int rc = crypto_bignum_mod(zb, p, out);
        crypto_bignum_deinit(zb, 0);
        return rc;
    }
    return crypto_bignum_sub(p, a, out);
}

static int bn_with_parity(struct crypto_bignum *y, const struct crypto_bignum *p, int odd)
{
    if ((crypto_bignum_is_odd(y) ? 1 : 0) == (odd ? 1 : 0))
        return 0;
    return bn_neg_mod(y, p, y);
}

static int sae_valid_scalar_bn(struct crypto_ec *ec, const struct crypto_bignum *s)
{
    return !crypto_bignum_is_zero(s) && !crypto_bignum_is_one(s) &&
           crypto_bignum_cmp(s, crypto_ec_get_order(ec)) < 0;
}

int lwac_sae_is_valid_scalar(const uint8_t scalar[32])
{
    struct crypto_ec *ec = crypto_ec_init(19);
    struct crypto_bignum *s;
    int ok = 0;
    if (!ec) return 0;
    s = crypto_bignum_init_set(scalar, 32);
    if (s) {
        ok = sae_valid_scalar_bn(ec, s);
        crypto_bignum_deinit(s, 1);
    }
    crypto_ec_deinit(ec);
    return ok;
}

int lwac_sae_is_valid_element(const uint8_t elem[64])
{
    struct crypto_ec *ec = crypto_ec_init(19);
    struct crypto_ec_point *pt;
    int ok = 0;
    if (!ec) return 0;
    pt = crypto_ec_point_from_bin(ec, elem);
    if (pt) {
        ok = !crypto_ec_point_is_at_infinity(ec, pt) && crypto_ec_point_is_on_curve(ec, pt);
        crypto_ec_point_deinit(pt, 0);
    }
    crypto_ec_deinit(ec);
    return ok;
}

int lwac_sae_rand_scalar(uint8_t out[32])
{
    int tries;
    for (tries = 0; tries < 64; tries++) {
        lwac_rand(out, 32);
        if (lwac_sae_is_valid_scalar(out))
            return 0;
    }
    return -1;
}

int lwac_sae_hunt_and_peck(const uint8_t mac_a[6], const uint8_t mac_b[6],
                           const uint8_t *pass, size_t pass_len, uint8_t pwe[64])
{
    struct crypto_ec *ec = crypto_ec_init(19);
    const struct crypto_bignum *p;
    uint8_t addrs[12], prime_bin[32], seed[32], val[32], input[LWAC_MAX_PASS + 1], x_bin[32];
    uint8_t stub[LWAC_MAX_PASS];
    uint8_t found = 0, odd = 0;
    int ctr, rc = -1;
    struct crypto_bignum *xb = NULL, *ysqr = NULL, *y = NULL;
    if (!ec || pass_len > LWAC_MAX_PASS)
        goto out;
    p = crypto_ec_get_prime(ec);
    if (crypto_bignum_to_bin(p, prime_bin, 32, 32) < 0)
        goto out;
    sae_max_min_mac(mac_a, mac_b, addrs);
    lwac_rand(stub, pass_len);
    memset(x_bin, 0, 32);

    for (ctr = 1; ctr <= 40 || !found; ctr++) {
        size_t i;
        uint8_t good = 0;
        if (ctr > 255)
            goto out;
        for (i = 0; i < pass_len; i++)
            input[i] = (uint8_t)((stub[i] & found) | (pass[i] & ~found));
        input[pass_len] = (uint8_t)ctr;
        hmac_sha256(addrs, 12, input, pass_len + 1, seed);
        sae_kdf_256(seed, "SAE Hunting and Pecking", prime_bin, 32, val, 32);

        if (memcmp(val, prime_bin, 32) < 0) {
            struct crypto_bignum *cand = crypto_bignum_init_set(val, 32);
            struct crypto_bignum *ys = cand ? crypto_ec_point_compute_y_sqr(ec, cand) : NULL;
            if (ys && crypto_bignum_legendre(ys, p) == 1)
                good = 0xff;
            if (ys) crypto_bignum_deinit(ys, 1);
            if (cand) crypto_bignum_deinit(cand, 1);
        }
        for (i = 0; i < 32; i++)
            x_bin[i] = (uint8_t)((x_bin[i] & found) | (val[i] & ~found));
        odd = (uint8_t)((odd & found) | ((seed[31] & 1) & ~found));
        found |= good;
    }

    xb = crypto_bignum_init_set(x_bin, 32);
    ysqr = xb ? crypto_ec_point_compute_y_sqr(ec, xb) : NULL;
    y = crypto_bignum_init();
    if (!xb || !ysqr || !y || bn_sqrt_p3m4(ysqr, p, y) != 0 || bn_with_parity(y, p, odd) != 0)
        goto out;
    memcpy(pwe, x_bin, 32);
    if (crypto_bignum_to_bin(y, pwe + 32, 32, 32) < 0)
        goto out;
    rc = 0;
out:
    forced_memzero(seed, sizeof(seed));
    forced_memzero(val, sizeof(val));
    forced_memzero(input, sizeof(input));
    forced_memzero(stub, sizeof(stub));
    if (xb) crypto_bignum_deinit(xb, 1);
    if (ysqr) crypto_bignum_deinit(ysqr, 1);
    if (y) crypto_bignum_deinit(y, 1);
    if (ec) crypto_ec_deinit(ec);
    return rc;
}

/* Simplified SWU map for P-256 (a = -3, Z = -10) per RFC 9380 §6.6.2 */
static struct crypto_ec_point *sae_sswu_p256(struct crypto_ec *ec, const struct crypto_bignum *u)
{
    const struct crypto_bignum *p = crypto_ec_get_prime(ec);
    const struct crypto_bignum *a = crypto_ec_get_a(ec);
    const struct crypto_bignum *b = crypto_ec_get_b(ec);
    struct crypto_bignum *one = crypto_bignum_init_uint(1);
    struct crypto_bignum *ten = crypto_bignum_init_uint(10);
    struct crypto_bignum *z = crypto_bignum_init();
    struct crypto_bignum *u2 = crypto_bignum_init();
    struct crypto_bignum *zu2 = crypto_bignum_init();
    struct crypto_bignum *m = crypto_bignum_init();
    struct crypto_bignum *t = crypto_bignum_init();
    struct crypto_bignum *x1 = crypto_bignum_init();
    struct crypto_bignum *x2 = crypto_bignum_init();
    struct crypto_bignum *y = crypto_bignum_init();
    struct crypto_bignum *ys1 = NULL, *ys2 = NULL;
    struct crypto_ec_point *pt = NULL;
    uint8_t xy[64];

    if (!one || !ten || !z || !u2 || !zu2 || !m || !t || !x1 || !x2 || !y)
        goto out;
    if (crypto_bignum_sub(p, ten, z) != 0) goto out;          /* Z = -10 mod p */
    if (crypto_bignum_sqrmod(u, p, u2) != 0) goto out;
    if (crypto_bignum_mulmod(z, u2, p, zu2) != 0) goto out;
    if (crypto_bignum_sqrmod(zu2, p, t) != 0) goto out;
    if (crypto_bignum_addmod(t, zu2, p, m) != 0) goto out;     /* m = (Z*u^2)^2 + Z*u^2 */

    if (crypto_bignum_is_zero(m)) {
        if (crypto_bignum_mulmod(z, a, p, t) != 0 ||
            crypto_bignum_inverse(t, p, t) != 0 ||
            crypto_bignum_mulmod(b, t, p, x1) != 0)
            goto out;
    } else {
        struct crypto_bignum *negb = crypto_bignum_init();
        if (!negb) goto out;
        if (bn_neg_mod(b, p, negb) != 0 ||
            crypto_bignum_inverse(a, p, t) != 0 ||
            crypto_bignum_mulmod(negb, t, p, x1) != 0 ||
            crypto_bignum_inverse(m, p, t) != 0 ||
            crypto_bignum_addmod(one, t, p, t) != 0 ||
            crypto_bignum_mulmod(x1, t, p, x1) != 0) {
            crypto_bignum_deinit(negb, 0);
            goto out;
        }
        crypto_bignum_deinit(negb, 0);
    }
    if (crypto_bignum_mulmod(zu2, x1, p, x2) != 0) goto out;

    ys1 = crypto_ec_point_compute_y_sqr(ec, x1);
    ys2 = crypto_ec_point_compute_y_sqr(ec, x2);
    if (!ys1 || !ys2) goto out;

    if (bn_sqrt_p3m4(ys1, p, y) == 0) {
        if (crypto_bignum_to_bin(x1, xy, 32, 32) < 0) goto out;
    } else if (bn_sqrt_p3m4(ys2, p, y) == 0) {
        if (crypto_bignum_to_bin(x2, xy, 32, 32) < 0) goto out;
    } else {
        goto out;
    }
    if (bn_with_parity(y, p, crypto_bignum_is_odd(u)) != 0 ||
        crypto_bignum_to_bin(y, xy + 32, 32, 32) < 0)
        goto out;
    pt = crypto_ec_point_from_bin(ec, xy);
out:
    crypto_bignum_deinit(one, 0);
    crypto_bignum_deinit(ten, 0);
    crypto_bignum_deinit(z, 0);
    crypto_bignum_deinit(u2, 0);
    crypto_bignum_deinit(zu2, 0);
    crypto_bignum_deinit(m, 0);
    crypto_bignum_deinit(t, 0);
    crypto_bignum_deinit(x1, 0);
    crypto_bignum_deinit(x2, 0);
    crypto_bignum_deinit(y, 0);
    if (ys1) crypto_bignum_deinit(ys1, 0);
    if (ys2) crypto_bignum_deinit(ys2, 0);
    return pt;
}

int lwac_sae_derive_pt(const uint8_t *ssid, size_t ssid_len,
                       const uint8_t *pass, size_t pass_len,
                       const uint8_t *id, size_t id_len, uint8_t pt_out[64])
{
    struct crypto_ec *ec = crypto_ec_init(19);
    const struct crypto_bignum *p;
    uint8_t ikm[160], prk[32], u_bin[48];
    struct crypto_bignum *u1b = NULL, *u2b = NULL, *u1 = NULL, *u2 = NULL;
    struct crypto_ec_point *p1 = NULL, *p2 = NULL, *sum = NULL;
    int rc = -1;
    if (!ec || pass_len + id_len > sizeof(ikm))
        goto out;
    p = crypto_ec_get_prime(ec);
    memcpy(ikm, pass, pass_len);
    if (id && id_len)
        memcpy(ikm + pass_len, id, id_len);
    /* HKDF-Extract(salt=ssid, ikm=pass||id) */
    hmac_sha256(ssid, ssid_len, ikm, pass_len + id_len, prk);

    sae_hkdf_expand(prk, "SAE Hash to Element u1 P1", u_bin, 48);
    u1b = crypto_bignum_init_set(u_bin, 48);
    u1 = crypto_bignum_init();
    if (!u1b || !u1 || crypto_bignum_mod(u1b, p, u1) != 0) goto out;

    sae_hkdf_expand(prk, "SAE Hash to Element u2 P2", u_bin, 48);
    u2b = crypto_bignum_init_set(u_bin, 48);
    u2 = crypto_bignum_init();
    if (!u2b || !u2 || crypto_bignum_mod(u2b, p, u2) != 0) goto out;

    p1 = sae_sswu_p256(ec, u1);
    p2 = sae_sswu_p256(ec, u2);
    sum = crypto_ec_point_init(ec);
    if (!p1 || !p2 || !sum || crypto_ec_point_add(ec, p1, p2, sum) != 0) goto out;
    if (crypto_ec_point_to_bin(ec, sum, pt_out, pt_out + 32) != 0) goto out;
    rc = 0;
out:
    forced_memzero(ikm, sizeof(ikm));
    forced_memzero(prk, sizeof(prk));
    if (u1b) crypto_bignum_deinit(u1b, 1);
    if (u2b) crypto_bignum_deinit(u2b, 1);
    if (u1) crypto_bignum_deinit(u1, 1);
    if (u2) crypto_bignum_deinit(u2, 1);
    if (p1) crypto_ec_point_deinit(p1, 1);
    if (p2) crypto_ec_point_deinit(p2, 1);
    if (sum) crypto_ec_point_deinit(sum, 1);
    if (ec) crypto_ec_deinit(ec);
    return rc;
}

int lwac_sae_pwe_from_pt(const uint8_t pt[64], const uint8_t mac_a[6], const uint8_t mac_b[6],
                         uint8_t pwe[64])
{
    struct crypto_ec *ec = crypto_ec_init(19);
    const struct crypto_bignum *r;
    uint8_t zero[32] = {0}, addrs[12], h[32];
    struct crypto_bignum *one = NULL, *rm1 = NULL, *hb = NULL, *val = NULL;
    struct crypto_ec_point *ptp = NULL, *res = NULL;
    int rc = -1;
    if (!ec) goto out;
    r = crypto_ec_get_order(ec);
    sae_max_min_mac(mac_a, mac_b, addrs);
    hmac_sha256(zero, 32, addrs, 12, h);

    one = crypto_bignum_init_uint(1);
    rm1 = crypto_bignum_init();
    hb = crypto_bignum_init_set(h, 32);
    val = crypto_bignum_init();
    ptp = crypto_ec_point_from_bin(ec, pt);
    res = crypto_ec_point_init(ec);
    if (!one || !rm1 || !hb || !val || !ptp || !res) goto out;
    if (crypto_bignum_sub(r, one, rm1) != 0 ||
        crypto_bignum_mod(hb, rm1, val) != 0 ||
        crypto_bignum_add(val, one, val) != 0 ||
        crypto_ec_point_mul(ec, ptp, val, res) != 0 ||
        crypto_ec_point_to_bin(ec, res, pwe, pwe + 32) != 0)
        goto out;
    rc = 0;
out:
    if (one) crypto_bignum_deinit(one, 0);
    if (rm1) crypto_bignum_deinit(rm1, 0);
    if (hb) crypto_bignum_deinit(hb, 1);
    if (val) crypto_bignum_deinit(val, 1);
    if (ptp) crypto_ec_point_deinit(ptp, 1);
    if (res) crypto_ec_point_deinit(res, 1);
    if (ec) crypto_ec_deinit(ec);
    return rc;
}

int lwac_sae_commit(const uint8_t pwe[64], const uint8_t rand_s[32], const uint8_t mask[32],
                    uint8_t out_scalar[32], uint8_t out_elem[64])
{
    struct crypto_ec *ec = crypto_ec_init(19);
    const struct crypto_bignum *r;
    struct crypto_bignum *rb = NULL, *mb = NULL, *sc = NULL;
    struct crypto_ec_point *pwep = NULL, *el = NULL;
    int rc = -1;
    if (!ec) goto out;
    r = crypto_ec_get_order(ec);
    rb = crypto_bignum_init_set(rand_s, 32);
    mb = crypto_bignum_init_set(mask, 32);
    sc = crypto_bignum_init();
    pwep = crypto_ec_point_from_bin(ec, pwe);
    el = crypto_ec_point_init(ec);
    if (!rb || !mb || !sc || !pwep || !el) goto out;
    if (crypto_bignum_addmod(rb, mb, r, sc) != 0 || !sae_valid_scalar_bn(ec, sc))
        goto out;
    if (crypto_ec_point_mul(ec, pwep, mb, el) != 0 ||
        crypto_ec_point_invert(ec, el) != 0 ||
        crypto_bignum_to_bin(sc, out_scalar, 32, 32) < 0 ||
        crypto_ec_point_to_bin(ec, el, out_elem, out_elem + 32) != 0)
        goto out;
    rc = 0;
out:
    if (rb) crypto_bignum_deinit(rb, 1);
    if (mb) crypto_bignum_deinit(mb, 1);
    if (sc) crypto_bignum_deinit(sc, 1);
    if (pwep) crypto_ec_point_deinit(pwep, 1);
    if (el) crypto_ec_point_deinit(el, 1);
    if (ec) crypto_ec_deinit(ec);
    return rc;
}

int lwac_sae_shared_secret(const uint8_t pwe[64], const uint8_t rand_s[32],
                           const uint8_t peer_scalar[32], const uint8_t peer_elem[64],
                           uint8_t out_k[32])
{
    struct crypto_ec *ec = crypto_ec_init(19);
    struct crypto_bignum *rb = NULL, *ps = NULL;
    struct crypto_ec_point *pwep = NULL, *pep = NULL, *t1 = NULL, *t2 = NULL;
    int rc = -1;
    if (!ec) goto out;
    pwep = crypto_ec_point_from_bin(ec, pwe);
    pep = crypto_ec_point_from_bin(ec, peer_elem);
    rb = crypto_bignum_init_set(rand_s, 32);
    ps = crypto_bignum_init_set(peer_scalar, 32);
    t1 = crypto_ec_point_init(ec);
    t2 = crypto_ec_point_init(ec);
    if (!pwep || !pep || !rb || !ps || !t1 || !t2) goto out;
    if (crypto_ec_point_is_at_infinity(ec, pep) || !crypto_ec_point_is_on_curve(ec, pep))
        goto out;
    if (crypto_ec_point_mul(ec, pwep, ps, t1) != 0 ||
        crypto_ec_point_add(ec, t1, pep, t2) != 0 ||
        crypto_ec_point_mul(ec, t2, rb, t1) != 0 ||
        crypto_ec_point_is_at_infinity(ec, t1) ||
        crypto_ec_point_to_bin(ec, t1, out_k, NULL) != 0)
        goto out;
    rc = 0;
out:
    if (rb) crypto_bignum_deinit(rb, 1);
    if (ps) crypto_bignum_deinit(ps, 1);
    if (pwep) crypto_ec_point_deinit(pwep, 1);
    if (pep) crypto_ec_point_deinit(pep, 1);
    if (t1) crypto_ec_point_deinit(t1, 1);
    if (t2) crypto_ec_point_deinit(t2, 1);
    if (ec) crypto_ec_deinit(ec);
    return rc;
}

int lwac_sae_derive_keys(const uint8_t k[32], const uint8_t scalar_a[32], const uint8_t scalar_b[32],
                         const uint8_t *rejected_groups, size_t rejected_len,
                         uint8_t kck[32], uint8_t pmk[32], uint8_t pmkid[16])
{
    struct crypto_ec *ec = crypto_ec_init(19);
    uint8_t zero[32] = {0}, keyseed[32], ctx[32], keys[64];
    struct crypto_bignum *sa = NULL, *sb = NULL, *sum = NULL;
    int rc = -1;
    if (!ec) goto out;
    hmac_sha256(rejected_len ? rejected_groups : zero, rejected_len ? rejected_len : 32,
                k, 32, keyseed);
    sa = crypto_bignum_init_set(scalar_a, 32);
    sb = crypto_bignum_init_set(scalar_b, 32);
    sum = crypto_bignum_init();
    if (!sa || !sb || !sum ||
        crypto_bignum_addmod(sa, sb, crypto_ec_get_order(ec), sum) != 0 ||
        crypto_bignum_to_bin(sum, ctx, 32, 32) < 0)
        goto out;
    sae_kdf_256(keyseed, "SAE KCK and PMK", ctx, 32, keys, 64);
    memcpy(kck, keys, 32);
    memcpy(pmk, keys + 32, 32);
    memcpy(pmkid, ctx, 16);
    rc = 0;
out:
    forced_memzero(keyseed, sizeof(keyseed));
    forced_memzero(keys, sizeof(keys));
    if (sa) crypto_bignum_deinit(sa, 1);
    if (sb) crypto_bignum_deinit(sb, 1);
    if (sum) crypto_bignum_deinit(sum, 1);
    if (ec) crypto_ec_deinit(ec);
    return rc;
}

int lwac_sae_confirm(const uint8_t kck[32], uint16_t send_confirm,
                     const uint8_t scalar[32], const uint8_t elem[64],
                     const uint8_t peer_scalar[32], const uint8_t peer_elem[64],
                     uint8_t out[32])
{
    uint8_t buf[2 + 32 + 64 + 32 + 64];
    lw_put_le16(buf, send_confirm);
    memcpy(buf + 2, scalar, 32);
    memcpy(buf + 34, elem, 64);
    memcpy(buf + 98, peer_scalar, 32);
    memcpy(buf + 130, peer_elem, 64);
    return hmac_sha256(kck, 32, buf, sizeof(buf), out);
}
