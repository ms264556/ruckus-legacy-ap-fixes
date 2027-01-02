// SPDX-License-Identifier: MIT
/*
 * ftbridge_crypto.c - Minimal, portable, zero-dependency crypto for rmc-ftbridge.
 */
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include "ftbridge_crypto.h"

void ft_secure_zero(void *p, size_t n)
{
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (n--)
        *vp++ = 0;
}

int ft_ct_differs(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    size_t i;
    for (i = 0; i < n; i++)
        d |= (uint8_t)(a[i] ^ b[i]);
    return d != 0;
}

int ft_rand_bytes(uint8_t *out, size_t len)
{
    int fd = open("/dev/urandom", O_RDONLY);
    size_t off = 0;
    if (fd < 0)
        return -1;
    while (off < len) {
        ssize_t r = read(fd, out + off, len - off);
        if (r <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)r;
    }
    close(fd);
    return 0;
}

/* ---- AES-128 (FIPS 197, compact portable C) ---- */

static const uint8_t aes_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t aes_rcon[10] = { 0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36 };

static uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00)); }

static void aes128_expand(const uint8_t key[16], uint8_t rk[176])
{
    int i;
    memcpy(rk, key, 16);
    for (i = 4; i < 44; i++) {
        uint8_t t[4];
        memcpy(t, rk + (i - 1) * 4, 4);
        if ((i & 3) == 0) {
            uint8_t u = t[0];
            t[0] = (uint8_t)(aes_sbox[t[1]] ^ aes_rcon[i / 4 - 1]);
            t[1] = aes_sbox[t[2]];
            t[2] = aes_sbox[t[3]];
            t[3] = aes_sbox[u];
        }
        rk[i * 4 + 0] = (uint8_t)(rk[(i - 4) * 4 + 0] ^ t[0]);
        rk[i * 4 + 1] = (uint8_t)(rk[(i - 4) * 4 + 1] ^ t[1]);
        rk[i * 4 + 2] = (uint8_t)(rk[(i - 4) * 4 + 2] ^ t[2]);
        rk[i * 4 + 3] = (uint8_t)(rk[(i - 4) * 4 + 3] ^ t[3]);
    }
}

static void aes_add_rk(uint8_t s[16], const uint8_t *rk)
{
    int i;
    for (i = 0; i < 16; i++) s[i] ^= rk[i];
}

void ft_aes128_enc(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
    uint8_t rk[176], s[16], t;
    int r, c;
    aes128_expand(key, rk);
    memcpy(s, in, 16);
    aes_add_rk(s, rk);
    for (r = 1; r <= 10; r++) {
        for (c = 0; c < 16; c++) s[c] = aes_sbox[s[c]];
        /* ShiftRows */
        t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
        if (r < 10) {
            for (c = 0; c < 16; c += 4) {
                uint8_t a = s[c], b = s[c + 1], cc = s[c + 2], d = s[c + 3];
                uint8_t xr = (uint8_t)(a ^ b ^ cc ^ d);
                s[c + 0] = (uint8_t)(a ^ xr ^ xtime((uint8_t)(a ^ b)));
                s[c + 1] = (uint8_t)(b ^ xr ^ xtime((uint8_t)(b ^ cc)));
                s[c + 2] = (uint8_t)(cc ^ xr ^ xtime((uint8_t)(cc ^ d)));
                s[c + 3] = (uint8_t)(d ^ xr ^ xtime((uint8_t)(d ^ a)));
            }
        }
        aes_add_rk(s, rk + r * 16);
    }
    memcpy(out, s, 16);
    ft_secure_zero(rk, sizeof(rk));
    ft_secure_zero(s, sizeof(s));
}

/* ---- RFC 3610 AES-128-CCM (L=2, nonce=13) ---- */

static void ccm_xor(uint8_t dst[16], const uint8_t src[16], size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) dst[i] ^= src[i];
}

static int ccm_cbc_mac(const uint8_t key[16], const uint8_t nonce[13],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *plain, size_t plain_len,
                       size_t tag_len, uint8_t t_full[16])
{
    uint8_t b[16], x[16];
    size_t off;
    memset(x, 0, 16);
    b[0] = (uint8_t)((aad_len > 0 ? 0x40 : 0x00) | (((tag_len - 2) / 2) << 3) | 1);
    memcpy(b + 1, nonce, 13);
    b[14] = (uint8_t)((plain_len >> 8) & 0xff);
    b[15] = (uint8_t)(plain_len & 0xff);
    ft_aes128_enc(key, b, x);
    if (aad_len > 0) {
        size_t first;
        if (aad_len >= 0xff00) return -1;
        memset(b, 0, 16);
        b[0] = (uint8_t)((aad_len >> 8) & 0xff);
        b[1] = (uint8_t)(aad_len & 0xff);
        first = aad_len < 14 ? aad_len : 14;
        memcpy(b + 2, aad, first);
        ccm_xor(x, b, 16);
        ft_aes128_enc(key, x, x);
        for (off = first; off < aad_len; off += 16) {
            size_t chunk = aad_len - off;
            if (chunk > 16) chunk = 16;
            ccm_xor(x, aad + off, chunk);
            ft_aes128_enc(key, x, x);
        }
    }
    for (off = 0; off < plain_len; off += 16) {
        size_t chunk = plain_len - off;
        if (chunk > 16) chunk = 16;
        ccm_xor(x, plain + off, chunk);
        ft_aes128_enc(key, x, x);
    }
    memcpy(t_full, x, 16);
    ft_secure_zero(b, sizeof(b));
    ft_secure_zero(x, sizeof(x));
    return 0;
}

static void ccm_ctr_crypt(const uint8_t key[16], const uint8_t nonce[13], uint16_t start_ctr,
                          const uint8_t *in, size_t len, uint8_t *out)
{
    uint8_t a[16], s[16];
    size_t off, i;
    uint16_t ctr = start_ctr;
    a[0] = 1;
    memcpy(a + 1, nonce, 13);
    for (off = 0; off < len; off += 16) {
        size_t chunk = len - off;
        if (chunk > 16) chunk = 16;
        a[14] = (uint8_t)(ctr >> 8);
        a[15] = (uint8_t)(ctr & 0xff);
        ctr++;
        ft_aes128_enc(key, a, s);
        for (i = 0; i < chunk; i++) out[off + i] = (uint8_t)(in[off + i] ^ s[i]);
    }
    ft_secure_zero(a, sizeof(a));
    ft_secure_zero(s, sizeof(s));
}

int ft_aes_ccm_encrypt(const uint8_t key[16], const uint8_t nonce[13],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *plain, size_t plain_len,
                       uint8_t *out, size_t tag_len)
{
    uint8_t t[16];
    if (plain_len > 0xffff || tag_len < 4 || tag_len > 16 || (tag_len & 1))
        return -1;
    if (ccm_cbc_mac(key, nonce, aad, aad_len, plain, plain_len, tag_len, t) != 0)
        return -1;
    ccm_ctr_crypt(key, nonce, 1, plain, plain_len, out);
    ccm_ctr_crypt(key, nonce, 0, t, tag_len, out + plain_len);
    ft_secure_zero(t, sizeof(t));
    return 0;
}

int ft_aes_ccm_decrypt(const uint8_t key[16], const uint8_t nonce[13],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *ct_and_tag, size_t ct_and_tag_len,
                       uint8_t *out, size_t tag_len)
{
    uint8_t t_calc[16], t_dec[16];
    size_t ct_len;
    if (tag_len < 4 || tag_len > 16 || (tag_len & 1) || ct_and_tag_len < tag_len)
        return -1;
    ct_len = ct_and_tag_len - tag_len;
    if (ct_len > 0xffff)
        return -1;
    ccm_ctr_crypt(key, nonce, 1, ct_and_tag, ct_len, out);
    ccm_ctr_crypt(key, nonce, 0, ct_and_tag + ct_len, tag_len, t_dec);
    if (ccm_cbc_mac(key, nonce, aad, aad_len, out, ct_len, tag_len, t_calc) != 0 ||
        ft_ct_differs(t_calc, t_dec, tag_len)) {
        ft_secure_zero(out, ct_len);
        ft_secure_zero(t_calc, sizeof(t_calc));
        ft_secure_zero(t_dec, sizeof(t_dec));
        return -1;
    }
    ft_secure_zero(t_calc, sizeof(t_calc));
    ft_secure_zero(t_dec, sizeof(t_dec));
    return 0;
}

/* ---- SHA-256 (FIPS 180-4) ---- */

static const uint32_t sha256_k[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static uint32_t ror32(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }

struct sha256_ctx { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t pos; };

static void sha256_block(uint32_t h[8], const uint8_t b[64])
{
    uint32_t w[64], a, bb, c, d, e, f, g, hh, t1, t2;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)b[i*4] << 24) | ((uint32_t)b[i*4+1] << 16) | ((uint32_t)b[i*4+2] << 8) | b[i*4+3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i-15], 7) ^ ror32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ror32(w[i-2], 17) ^ ror32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a = h[0]; bb = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    for (i = 0; i < 64; i++) {
        uint32_t S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
        t1 = hh + S1 + ch + sha256_k[i] + w[i];
        t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1; d = c; c = bb; bb = a; a = t1 + t2;
    }
    h[0] += a; h[1] += bb; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static void sha256_init(struct sha256_ctx *c)
{
    c->h[0]=0x6a09e667u; c->h[1]=0xbb67ae85u; c->h[2]=0x3c6ef372u; c->h[3]=0xa54ff53au;
    c->h[4]=0x510e527fu; c->h[5]=0x9b05688cu; c->h[6]=0x1f83d9abu; c->h[7]=0x5be0cd19u;
    c->len = 0; c->pos = 0;
}

static void sha256_update(struct sha256_ctx *c, const uint8_t *d, size_t n)
{
    c->len += n;
    while (n > 0) {
        size_t take = 64 - c->pos;
        if (take > n) take = n;
        memcpy(c->buf + c->pos, d, take);
        c->pos += take; d += take; n -= take;
        if (c->pos == 64) { sha256_block(c->h, c->buf); c->pos = 0; }
    }
}

static void sha256_final(struct sha256_ctx *c, uint8_t out[32])
{
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80;
    uint8_t lenb[8];
    int i;
    sha256_update(c, &pad, 1);
    pad = 0;
    while (c->pos != 56) sha256_update(c, &pad, 1);
    for (i = 0; i < 8; i++) lenb[i] = (uint8_t)(bits >> (56 - i * 8));
    sha256_update(c, lenb, 8);
    for (i = 0; i < 8; i++) {
        out[i*4+0] = (uint8_t)(c->h[i] >> 24);
        out[i*4+1] = (uint8_t)(c->h[i] >> 16);
        out[i*4+2] = (uint8_t)(c->h[i] >> 8);
        out[i*4+3] = (uint8_t)(c->h[i]);
    }
    ft_secure_zero(c, sizeof(*c));
}

void ft_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    struct sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, data, len);
    sha256_final(&c, out);
}

void ft_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *data, size_t data_len, uint8_t out[32])
{
    uint8_t k[64], ipad[64], opad[64], inner[32];
    struct sha256_ctx c;
    size_t i;
    memset(k, 0, sizeof(k));
    if (key_len > 64) ft_sha256(key, key_len, k);
    else memcpy(k, key, key_len);
    for (i = 0; i < 64; i++) { ipad[i] = (uint8_t)(k[i] ^ 0x36); opad[i] = (uint8_t)(k[i] ^ 0x5c); }
    sha256_init(&c); sha256_update(&c, ipad, 64); sha256_update(&c, data, data_len); sha256_final(&c, inner);
    sha256_init(&c); sha256_update(&c, opad, 64); sha256_update(&c, inner, 32); sha256_final(&c, out);
    ft_secure_zero(k, sizeof(k));
    ft_secure_zero(ipad, sizeof(ipad));
    ft_secure_zero(opad, sizeof(opad));
    ft_secure_zero(inner, sizeof(inner));
}

static void ft_kdf(const uint8_t key[32], const char *label, const uint8_t *ctx, size_t ctx_len,
                   uint8_t *out, size_t len)
{
    uint8_t buf[160], dig[32];
    size_t llen = strlen(label), off;
    uint16_t iter;
    for (iter = 1, off = 0; off < len; iter++, off += 32) {
        buf[0] = (uint8_t)(iter & 0xff);
        buf[1] = (uint8_t)(iter >> 8);
        memcpy(buf + 2, label, llen);
        memcpy(buf + 2 + llen, ctx, ctx_len);
        buf[2 + llen + ctx_len] = (uint8_t)((len * 8) & 0xff);
        buf[3 + llen + ctx_len] = (uint8_t)((len * 8) >> 8);
        ft_hmac_sha256(key, 32, buf, 4 + llen + ctx_len, dig);
        memcpy(out + off, dig, len - off < 32 ? len - off : 32);
    }
    ft_secure_zero(buf, sizeof(buf));
    ft_secure_zero(dig, sizeof(dig));
}

int ft_derive_r1(const uint8_t xxkey[32], const uint8_t *ssid, size_t ssid_len,
                 const uint8_t mdid[2], const uint8_t *r0kh, size_t r0kh_len,
                 const uint8_t r1kh[6], const uint8_t sta[6],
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
    ft_sha256(ctx, 22, h);
    memcpy(r0_name, h, 16);
    memcpy(ctx, "FT-R1N", 6);
    memcpy(ctx + 6, h, 16);
    memcpy(ctx + 22, r1kh, 6);
    memcpy(ctx + 28, sta, 6);
    ft_sha256(ctx, 34, h);
    memcpy(r1_name, h, 16);
    ft_kdf(r0, "FT-R1", ctx + 22, 12, r1, 32);
    ft_secure_zero(r0, sizeof(r0));
    ft_secure_zero(ctx, sizeof(ctx));
    ft_secure_zero(h, sizeof(h));
    return 0;
}
