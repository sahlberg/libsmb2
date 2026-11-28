/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
/*
   Copyright (C) 2018 by Ronnie Sahlberg <ronniesahlberg@gmail.com>

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU Lesser General Public License as published by
   the Free Software Foundation; either version 2.1 of the License, or
   (at your option) any later version.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU Lesser General Public License for more details.

   You should have received a copy of the GNU Lesser General Public License
   along with this program; if not, see <http://www.gnu.org/licenses/>.
*/
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif

#ifdef HAVE_STDLIB_H
#include <stdlib.h>
#endif

#ifdef HAVE_STRING_H
#include <string.h>
#endif

#ifdef STDC_HEADERS
#include <stddef.h>
#endif

#ifdef HAVE_SYS_TYPES_H
#include <sys/types.h>
#endif

#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#ifdef HAVE_SYS_UNISTD_H
#include <sys/unistd.h>
#endif

#include "compat.h"

#include "smb2-signing.h"

#define EBC 1

#ifndef CBC
#define CBC 1
#endif

#include "aes.h"
#include "aes-armv8.h"
#include "sha.h"
#include "sha-private.h"

#define AES128_KEY_LEN     16
#define AES_BLOCK_SIZE     16

static
int aes_cmac_shift_left(uint8_t data[AES128_KEY_LEN])
{
        int i = 0;
        int cin = 0;
        int cout = 0;

        for (i = AES128_KEY_LEN - 1; i >= 0; i--) {
            cout = ((int) data[i] & 0x80) >> 7;
            data[i] = (data[i] << 1) | cin;
            cin = cout;
        }

        return cout;
}

static
void aes_cmac_xor(
    uint8_t data[AES128_KEY_LEN],
    const uint8_t value[AES128_KEY_LEN]
    )
{
        int i = 0;

        for (i = 0; i < AES128_KEY_LEN; i++) {
            data[i] ^= value[i];
        }
}

static
void aes_cmac_sub_keys(
    uint8_t key[AES128_KEY_LEN],
    uint8_t sub_key1[AES128_KEY_LEN],
    uint8_t sub_key2[AES128_KEY_LEN]
    )
{
        uint8_t zero[AES128_KEY_LEN] = {0};
        static const uint8_t rb[AES128_KEY_LEN] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x87};

        AES128_ECB_encrypt(zero, key, sub_key1);
        if (aes_cmac_shift_left(sub_key1)) {
                aes_cmac_xor(sub_key1, rb);
        }

        memcpy(sub_key2, sub_key1, AES128_KEY_LEN);

        if (aes_cmac_shift_left(sub_key2)) {
                aes_cmac_xor(sub_key2, rb);
        }
}

#if ((defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))) || \
     SMB2_ARMV8_AES) && !defined(HAVE_OPENSSL)
/* Gather bytes across iovec boundaries. */
static void smb2_iov_gather(const struct smb2_iovec *iov, size_t niov, size_t *v, size_t *at, uint8_t *out,
                            size_t want)
{
        while (want > 0 && *v < niov) {
                size_t take = iov[*v].len - *at;

                if (take > want) {
                        take = want;
                }
                if (take > 0) { /* an empty iovec may have no buffer */
                        memcpy(out, iov[*v].buf + *at, take);
                }
                out += take;
                want -= take;
                *at += take;
                if (*at == iov[*v].len) {
                        (*v)++;
                        *at = 0;
                }
        }
}
#endif /* !HAVE_OPENSSL */

#if defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__)) && \
    !defined(HAVE_OPENSSL)
/* AES-CMAC with the CPU's AES instructions: the key expanded once per message, each block ten
 * instructions. The portable code below expands the key again for every 16-byte block and runs AES a
 * byte at a time, which limited a signed SMB3 transfer to a few MB/s on a PS5. Results are the same
 * (RFC 4493). Used when the compiler targets AES-NI (the PS5's Zen 2) or CPUID reports it. */
#include <emmintrin.h>
#include <wmmintrin.h>
#ifndef __AES__
#include <cpuid.h>
#endif

#define SMB2_AESNI __attribute__((target("aes,sse2")))

SMB2_AESNI static __m128i smb2_aesni_expand(__m128i key, __m128i assist)
{
        assist = _mm_shuffle_epi32(assist, 0xff);
        key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
        key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
        key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
        return _mm_xor_si128(key, assist);
}

#define SMB2_AESNI_ROUND(i, rcon) \
        rk[i] = smb2_aesni_expand(rk[i - 1], _mm_aeskeygenassist_si128(rk[i - 1], rcon))

SMB2_AESNI static void smb2_aesni_key(const uint8_t key[16], __m128i rk[11])
{
        rk[0] = _mm_loadu_si128((const __m128i *)(const void *)key);
        SMB2_AESNI_ROUND(1, 0x01);
        SMB2_AESNI_ROUND(2, 0x02);
        SMB2_AESNI_ROUND(3, 0x04);
        SMB2_AESNI_ROUND(4, 0x08);
        SMB2_AESNI_ROUND(5, 0x10);
        SMB2_AESNI_ROUND(6, 0x20);
        SMB2_AESNI_ROUND(7, 0x40);
        SMB2_AESNI_ROUND(8, 0x80);
        SMB2_AESNI_ROUND(9, 0x1b);
        SMB2_AESNI_ROUND(10, 0x36);
}

SMB2_AESNI static __m128i smb2_aesni_encrypt(__m128i b, const __m128i rk[11])
{
        int r;

        b = _mm_xor_si128(b, rk[0]);
        for (r = 1; r < 10; r++) {
                b = _mm_aesenc_si128(b, rk[r]);
        }
        return _mm_aesenclast_si128(b, rk[10]);
}

static int smb2_aesni_available(void)
{
#ifdef __AES__
        return 1;
#else
        /* contexts on several threads ask at once: every one finds the same
         * answer, but the cache still has to be atomic */
        static int known = -1;
        int v = __atomic_load_n(&known, __ATOMIC_RELAXED);
        unsigned int a, b, c, d;

        if (v < 0) {
                v = __get_cpuid(1, &a, &b, &c, &d) && (c & bit_AES) != 0;
                __atomic_store_n(&known, v, __ATOMIC_RELAXED);
        }
        return v;
#endif
}

/* the expanded key and CMAC's two subkeys (RFC 4493 2.3) */
SMB2_AESNI static void smb2_aesni_setup(const uint8_t key[16], __m128i rk[11], uint8_t sub_key1[16],
                                        uint8_t sub_key2[16])
{
        smb2_aesni_key(key, rk);
        _mm_storeu_si128((__m128i *)(void *)sub_key1, smb2_aesni_encrypt(_mm_setzero_si128(), rk));
        if (aes_cmac_shift_left(sub_key1)) {
                sub_key1[15] ^= 0x87;
        }
        memcpy(sub_key2, sub_key1, 16);
        if (aes_cmac_shift_left(sub_key2)) {
                sub_key2[15] ^= 0x87;
        }
}

SMB2_AESNI static void smb2_aesni_cmac(const uint8_t key[16], const uint8_t *msg, uint64_t msg_len,
                                       uint8_t mac[16])
{
        __m128i rk[11];
        uint8_t sub_key1[16], sub_key2[16], last[16];
        uint64_t n = (msg_len + 15) / 16;
        uint64_t rem = msg_len % 16;
        uint64_t i;
        int complete = n != 0 && rem == 0;
        __m128i x;

        smb2_aesni_setup(key, rk, sub_key1, sub_key2);
        if (n == 0) {
                n = 1;
        }
        x = _mm_setzero_si128();
        for (i = 0; i < n - 1; i++) {
                x = smb2_aesni_encrypt(_mm_xor_si128(x, _mm_loadu_si128((const __m128i *)(const void *)(msg + i * 16))), rk);
        }
        if (complete) {
                memcpy(last, msg + i * 16, 16);
                aes_cmac_xor(last, sub_key1);
        } else {
                memcpy(last, msg + i * 16, (size_t)rem);
                last[rem] = 0x80;
                memset(last + rem + 1, 0, 16 - ((size_t)rem + 1));
                aes_cmac_xor(last, sub_key2);
        }
        x = smb2_aesni_encrypt(_mm_xor_si128(x, _mm_loadu_si128((const __m128i *)(const void *)last)), rk);
        _mm_storeu_si128((__m128i *)(void *)mac, x);
}


/* The same CMAC over a message in pieces, without first copying it into one buffer: a signed 1 MB read
 * or write allocated and copied the whole message for every signature. */
SMB2_AESNI static void smb2_aesni_cmac_iov(const uint8_t key[16], const struct smb2_iovec *iov, size_t niov,
                                           uint64_t msg_len, uint8_t mac[16])
{
        __m128i rk[11];
        uint8_t sub_key1[16], sub_key2[16], last[16];
        uint64_t n = (msg_len + 15) / 16;
        uint64_t rem = msg_len % 16;
        uint64_t i;
        int complete = n != 0 && rem == 0;
        size_t v = 0, at = 0;
        __m128i x = _mm_setzero_si128();

        smb2_aesni_setup(key, rk, sub_key1, sub_key2);
        if (n == 0) {
                n = 1;
        }
        for (i = 0; i < n - 1; i++) {
                __m128i m;

                while (v < niov && at == iov[v].len) {
                        v++;
                        at = 0;
                }
                if (v < niov && iov[v].len - at >= 16) {
                        m = _mm_loadu_si128((const __m128i *)(const void *)(iov[v].buf + at));
                        at += 16;
                } else {
                        uint8_t block[16];

                        smb2_iov_gather(iov, niov, &v, &at, block, 16);
                        m = _mm_loadu_si128((const __m128i *)(const void *)block);
                }
                x = smb2_aesni_encrypt(_mm_xor_si128(x, m), rk);
        }
        memset(last, 0, 16);
        if (complete) {
                smb2_iov_gather(iov, niov, &v, &at, last, 16);
                aes_cmac_xor(last, sub_key1);
        } else {
                smb2_iov_gather(iov, niov, &v, &at, last, (size_t)rem);
                last[rem] = 0x80;
                aes_cmac_xor(last, sub_key2);
        }
        x = smb2_aesni_encrypt(_mm_xor_si128(x, _mm_loadu_si128((const __m128i *)(const void *)last)), rk);
        _mm_storeu_si128((__m128i *)(void *)mac, x);
}
#endif

#if SMB2_ARMV8_AES
#define SMB2_ARMV8 __attribute__((target("+crypto")))

#include <arm_neon.h>

SMB2_ARMV8 static void smb2_armv8_setup(const uint8_t key[16], struct smb2_aes128_keys *rk,
                                        uint8_t sub_key1[16], uint8_t sub_key2[16])
{
        smb2_armv8_aes128_expand_key(key, rk);
        memset(sub_key1, 0, 16);
        smb2_armv8_aes128_encrypt_block(sub_key1, rk, sub_key1);
        if (aes_cmac_shift_left(sub_key1)) {
                sub_key1[15] ^= 0x87;
        }
        memcpy(sub_key2, sub_key1, 16);
        if (aes_cmac_shift_left(sub_key2)) {
                sub_key2[15] ^= 0x87;
        }
}

SMB2_ARMV8 static void smb2_armv8_cmac_iov(const uint8_t key[16], const struct smb2_iovec *iov, size_t niov,
                                           uint64_t msg_len, uint8_t mac[16])
{
        struct smb2_aes128_keys rk;
        uint8_t sub_key1[16], sub_key2[16], last[16];
        size_t v = 0, at = 0;
        uint8x16_t x = vdupq_n_u8(0);

        smb2_armv8_setup(key, &rk, sub_key1, sub_key2);
        while (msg_len > 16) {
                uint8x16_t m;

                while (v < niov && at == iov[v].len) {
                        v++;
                        at = 0;
                }
                if (v < niov && iov[v].len - at >= 16) {
                        m = vld1q_u8(iov[v].buf + at);
                        at += 16;
                } else {
                        uint8_t block[16];

                        smb2_iov_gather(iov, niov, &v, &at, block, 16);
                        m = vld1q_u8(block);
                }
                x = smb2_armv8_aes128_encrypt(veorq_u8(x, m), &rk);
                msg_len -= 16;
        }
        memset(last, 0, 16);
        if (msg_len == 16) {
                smb2_iov_gather(iov, niov, &v, &at, last, 16);
                aes_cmac_xor(last, sub_key1);
        } else {
                smb2_iov_gather(iov, niov, &v, &at, last, (size_t)msg_len);
                last[msg_len] = 0x80;
                aes_cmac_xor(last, sub_key2);
        }
        x = smb2_armv8_aes128_encrypt(veorq_u8(x, vld1q_u8(last)), &rk);
        vst1q_u8(mac, x);
}
#endif /* SMB2_ARMV8_AES */

void smb3_aes_cmac_128(uint8_t key[AES128_KEY_LEN],
                   uint8_t * msg,
                   uint64_t msg_len,
                   uint8_t mac[AES128_KEY_LEN]
                  )
{
#if defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__)) && !defined(HAVE_OPENSSL)
        if (smb2_aesni_available()) {
                smb2_aesni_cmac(key, msg, msg_len, mac);
                return;
        }
#endif
        uint8_t sub_key1[AES128_KEY_LEN] = {0};
        uint8_t sub_key2[AES128_KEY_LEN] = {0};
        uint8_t scratch[AES128_KEY_LEN] = {0};
        uint64_t n = (msg_len + AES128_KEY_LEN - 1) / AES128_KEY_LEN;
        uint64_t rem = msg_len % AES128_KEY_LEN;
        uint64_t i = 0;
        int is_last_block_complete = n != 0 && rem == 0;

        if (n == 0) {
                n = 1;
        }

        aes_cmac_sub_keys(key, sub_key1, sub_key2);

        memset(mac, 0, AES128_KEY_LEN);

        for (i = 0; i < n - 1; i++) {
                aes_cmac_xor(mac, &msg[i*AES128_KEY_LEN]);
                AES128_ECB_encrypt(mac, key, scratch);
                memcpy(mac, scratch, AES128_KEY_LEN);
        }

        if (is_last_block_complete) {
                memcpy(scratch, &msg[i*AES128_KEY_LEN], AES128_KEY_LEN);
                aes_cmac_xor(scratch, sub_key1);
        } else {
                memcpy(scratch, &msg[i*AES128_KEY_LEN], (size_t)rem);
                scratch[rem] = 0x80;
                memset(&scratch[rem + 1], 0, AES128_KEY_LEN - ((size_t)rem + 1));
                aes_cmac_xor(scratch, sub_key2);
        }

        aes_cmac_xor(mac, scratch);
        AES128_ECB_encrypt(mac, key, scratch);
        memcpy(mac, scratch, AES128_KEY_LEN);
}

#ifdef HAVE_OPENSSL
#include <openssl/core_names.h>
#include <openssl/evp.h>

static int smb2_openssl_mac(const char *name, const char *param, const char *value,
                            const uint8_t key[SMB2_KEY_SIZE], const struct smb2_iovec *iov,
                            size_t niov, uint8_t mac[32])
{
        EVP_MAC *m;
        EVP_MAC_CTX *ctx = NULL;
        OSSL_PARAM params[2];
        size_t i, len;
        int rc = -1;

        m = EVP_MAC_fetch(NULL, name, NULL);
        if (m == NULL) {
                return -1;
        }
        ctx = EVP_MAC_CTX_new(m);
        if (ctx == NULL) {
                goto out;
        }
        params[0] = OSSL_PARAM_construct_utf8_string(param, (char *)value, 0);
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_MAC_init(ctx, key, SMB2_KEY_SIZE, params) != 1) {
                goto out;
        }
        for (i = 0; i < niov; i++) {
                if (iov[i].len && EVP_MAC_update(ctx, iov[i].buf, iov[i].len) != 1) {
                        goto out;
                }
        }
        if (EVP_MAC_final(ctx, mac, &len, 32) != 1) {
                goto out;
        }
        rc = 0;
 out:
        EVP_MAC_CTX_free(ctx);
        EVP_MAC_free(m);
        return rc;
}
#endif

#ifdef HAVE_OPENSSL
/* AES-GMAC, MS-SMB2 3.1.4.1: AES-128-GCM with the message as additional
 * data and its tag as the signature. The nonce is the MessageId, then the
 * server and cancel bits. */
static int smb2_openssl_gmac(const uint8_t key[SMB2_KEY_SIZE],
                             const struct smb2_iovec *iov, size_t niov,
                             uint8_t mac[16])
{
        EVP_CIPHER *cipher;
        EVP_CIPHER_CTX *ctx = NULL;
        uint8_t nonce[12] = {0};
        uint8_t tail[16];
        size_t i;
        int len, rc = -1;

        memcpy(nonce, iov[0].buf + 24, 8);
        if (iov[0].buf[16] & SMB2_FLAGS_SERVER_TO_REDIR) {
                nonce[8] |= 0x01;
        }
        if (iov[0].buf[12] == SMB2_CANCEL && iov[0].buf[13] == 0) {
                nonce[8] |= 0x02;
        }

        cipher = EVP_CIPHER_fetch(NULL, "AES-128-GCM", NULL);
        if (cipher == NULL) {
                return -1;
        }
        ctx = EVP_CIPHER_CTX_new();
        if (ctx == NULL ||
            EVP_EncryptInit_ex(ctx, cipher, NULL, key, nonce) != 1) {
                goto out;
        }
        for (i = 0; i < niov; i++) {
                if (iov[i].len &&
                    EVP_EncryptUpdate(ctx, NULL, &len, iov[i].buf,
                                      (int)iov[i].len) != 1) {
                        goto out;
                }
        }
        if (EVP_EncryptFinal_ex(ctx, tail, &len) != 1 ||
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, mac) != 1) {
                goto out;
        }
        rc = 0;
 out:
        EVP_CIPHER_CTX_free(ctx);
        EVP_CIPHER_free(cipher);
        return rc;
}
#endif

int
smb2_calc_signature(struct smb2_context *smb2, uint8_t *signature,
                    struct smb2_iovec *iov, size_t niov)

{
        /* Clear the smb2 header signature field field */
        memset(iov[0].buf + 48, 0, 16);

#ifdef HAVE_OPENSSL
        {
                uint8_t mac[32];
                int rc;

                if (smb2->dialect == SMB2_VERSION_0311 &&
                    smb2->signing_algorithm == SMB2_SIGNING_AES_GMAC) {
                        rc = smb2_openssl_gmac(smb2->signing_key, iov,
                                               niov, mac);
                } else if (smb2->dialect > SMB2_VERSION_0210) {
                        rc = smb2_openssl_mac(OSSL_MAC_NAME_CMAC, OSSL_MAC_PARAM_CIPHER, "AES-128-CBC",
                                              smb2->signing_key, iov, niov, mac);
                } else {
                        rc = smb2_openssl_mac(OSSL_MAC_NAME_HMAC, OSSL_MAC_PARAM_DIGEST, "SHA256",
                                              smb2->signing_key, iov, niov, mac);
                }
                if (rc) {
                        smb2_set_error(smb2, "Failed to calculate the signature");
                        return -1;
                }
                memcpy(&signature[0], mac, SMB2_SIGNATURE_SIZE);
                return 0;
        }
#else
        if (smb2->dialect > SMB2_VERSION_0210) {
                size_t i = 0;
                size_t len = 0, offset = 0;
                uint8_t aes_mac[AES_BLOCK_SIZE];
                /* combine the buffers into one */
                uint8_t *msg = NULL;

                for (i=0; i < niov; i++) {
                        len += iov[i].len;
                }
#if defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))
                if (smb2_aesni_available()) {
                        smb2_aesni_cmac_iov(smb2->signing_key, iov, niov, len, aes_mac);
                        memcpy(&signature[0], aes_mac, SMB2_SIGNATURE_SIZE);
                        return 0;
                }
#endif
#if SMB2_ARMV8_AES
                if (smb2_armv8_available()) {
                        smb2_armv8_cmac_iov(smb2->signing_key, iov, niov, len, aes_mac);
                        memcpy(&signature[0], aes_mac, SMB2_SIGNATURE_SIZE);
                        return 0;
                }
#endif
                msg = (uint8_t *) malloc(len);
                if (msg == NULL) {
                        smb2_set_error(smb2, "Failed to allocate buffer for "
                                       "signature calculation");
                        return -1;
                }

                for (i=0; i < niov; i++) {
                        memcpy(msg + offset, iov[i].buf, iov[i].len);
                        offset += iov[i].len;
                }
                smb3_aes_cmac_128(smb2->signing_key, msg, offset, aes_mac);
                free(msg);
                memcpy(&signature[0], aes_mac, SMB2_SIGNATURE_SIZE);
        } else {
                HMACContext ctx;
                uint8_t digest[USHAMaxHashSize];
                size_t i;

                hmacReset(&ctx, SHA256, &smb2->signing_key[0], SMB2_KEY_SIZE);
                for (i=0; i < niov; i++) {
                        hmacInput(&ctx, iov[i].buf, iov[i].len);
                }
                hmacResult(&ctx, digest);
                memcpy(&signature[0], digest, SMB2_SIGNATURE_SIZE);
        }

        return 0;
#endif
}

int
smb2_pdu_add_signature(struct smb2_context *smb2,
                       struct smb2_pdu *pdu
                       )
{
        struct smb2_header *hdr = NULL;
        uint8_t signature[16] = {0};
        struct smb2_iovec *iov = NULL;
        int niov;

        if (pdu->header.command == SMB2_SESSION_SETUP) {
                /* the first session setup response with ok status
                 * is the first signed message
                 */
                if (pdu->header.status != 0 ||
                                !(pdu->header.flags & SMB2_FLAGS_SERVER_TO_REDIR)) {
                        return 0;
                }
        }
        if (pdu->out.niov < 2) {
                smb2_set_error(smb2, "Too few vectors to sign");
                return -1;
        }
        if (pdu->out.iov[0].len != SMB2_HEADER_SIZE) {
                smb2_set_error(smb2, "First vector is not same size as smb2 "
                               "header");
                return -1;
        }
        if (smb2->session_id == 0) {
                return 0; /* DO NOT sign the PDU if session id is 0 */
        }
        if (smb2->session_key_size == 0) {
                return -1;
        }

        hdr = &pdu->header;

        /* Set the flag before calculating signature */
        iov = &pdu->out.iov[0];
        niov = pdu->out.niov;
        hdr->flags |= SMB2_FLAGS_SIGNED;
        smb2_set_uint32(iov, 16, hdr->flags);

        /* sign the pdu and store the signature in pdu->header.signature
         * if pdu is signed then add SMB2_FLAGS_SIGNED to pdu->header.flags
         */
        if (smb2_calc_signature(smb2, signature, iov, niov) < 0) {
                return -1;
        }

        memcpy(&(hdr->signature[0]), signature, SMB2_SIGNATURE_SIZE);
        memcpy(iov->buf + 48, hdr->signature, 16);

        return 0;
}

int
smb2_pdu_check_signature(struct smb2_context *smb2,
                         struct smb2_pdu *pdu
                         )
{
        return 0;
}
