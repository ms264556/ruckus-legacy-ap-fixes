// SPDX-License-Identifier: MIT
/*
 * ftbridge_crypto.h - Standalone AES-128-CCM (RFC 3610), SHA-256, HMAC-SHA256,
 * and IEEE 802.11r FT-R0/FT-R1 key derivation for rmc-ftbridge.
 */
#ifndef FTBRIDGE_CRYPTO_H
#define FTBRIDGE_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

void ft_secure_zero(void *p, size_t n);
int ft_ct_differs(const uint8_t *a, const uint8_t *b, size_t n);
int ft_rand_bytes(uint8_t *out, size_t len);

void ft_aes128_enc(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);

/* RFC 3610 AES-128-CCM, L=2, nonce_len=13, tag_len=16 (matches lwac_aes_ccm_*). */
int ft_aes_ccm_encrypt(const uint8_t key[16], const uint8_t nonce[13],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *plain, size_t plain_len,
                       uint8_t *out, size_t tag_len);
int ft_aes_ccm_decrypt(const uint8_t key[16], const uint8_t nonce[13],
                       const uint8_t *aad, size_t aad_len,
                       const uint8_t *ct_and_tag, size_t ct_and_tag_len,
                       uint8_t *out, size_t tag_len);

void ft_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void ft_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *data, size_t data_len, uint8_t out[32]);

/*
 * IEEE 802.11r key hierarchy (matches lwac_ft_r1 bit-for-bit):
 *   PMKR0Name, PMK-R1, PMKR1Name from XXKey, SSID, MDID(2), R0KH-ID, R1KH-ID(6), STA(6).
 */
int ft_derive_r1(const uint8_t xxkey[32], const uint8_t *ssid, size_t ssid_len,
                 const uint8_t mdid[2], const uint8_t *r0kh, size_t r0kh_len,
                 const uint8_t r1kh[6], const uint8_t sta[6],
                 uint8_t r0_name[16], uint8_t r1[32], uint8_t r1_name[16]);

#endif
