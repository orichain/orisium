#ifndef UTILITIES_CRYPTO_H
#define UTILITIES_CRYPTO_H

#include "constants.h"
#include "fips202.h"
#include "log.h"
#include "oritlsf.h"
#include "poly1305-donna.h"
#include "randombytes.h"
#include "types.h"
#include <string.h>

static inline void calculate_mac(
        uint8_t* key_mac,
        uint8_t *data_4mac,
        uint8_t *mac,
        const size_t data_4mac_len
        )
{
    poly1305_context ctx;
    poly1305_init(&ctx, key_mac);
    poly1305_update(&ctx, data_4mac, data_4mac_len);
    poly1305_finish(&ctx, mac);
}

status_t encrypt_decrypt_256(
        const char* label,
        oritlsf_pool_t *pool,
        uint8_t* key_aes,
        uint8_t* nonce,
        uint32_t *ctr,
        uint8_t *data,
        uint8_t *encrypted_decrypted_data,
        size_t data_len
        );

status_t encrypt_decrypt_128(
        const char* label,
        oritlsf_pool_t *pool,
        uint8_t* key_aes,
        uint8_t* nonce,
        uint32_t *ctr,
        uint8_t *data,
        uint8_t *encrypted_decrypted_data,
        size_t data_len
        );

static inline status_t compare_mac(
        uint8_t *key_mac,
        uint8_t *data,
        const size_t data_len,
        uint8_t *data_4mac
        )
{
    uint8_t mac[AES_TAG_BYTES];
    poly1305_context ctx;
    poly1305_init(&ctx, key_mac);
    poly1305_update(&ctx, data, data_len);
    poly1305_finish(&ctx, mac);
    if (!poly1305_verify(mac, data_4mac)) {
        return FAILURE_MACMSMTCH;
    }
    return SUCCESS;
}

static inline int kdf(uint8_t *out, size_t outlen,
        const uint8_t *key, size_t key_len,
        const uint8_t *info, size_t info_len)
{
    if ((key_len > UINT32_MAX) ||
            (info_len > UINT32_MAX))
        return -1;
    if (!out && outlen)
        return -1;
    shake256incctx st;
    uint8_t buffer[4];
    shake256_inc_init(&st);
    const uint8_t tag = 0xFF;
    shake256_inc_absorb(&st, &tag, 1);
    const uint8_t key_header = 0x01;
    shake256_inc_absorb(&st, &key_header, 1);
    buffer[0] = (uint8_t)(key_len >> 24);
    buffer[1] = (uint8_t)(key_len >> 16);
    buffer[2] = (uint8_t)(key_len >> 8);
    buffer[3] = (uint8_t)(key_len);
    shake256_inc_absorb(&st, buffer, 4);
    if (key && key_len)
        shake256_inc_absorb(&st, key, key_len);
    const uint8_t info_header = 0x02;
    shake256_inc_absorb(&st, &info_header, 1);
    buffer[0] = (uint8_t)(info_len >> 24);
    buffer[1] = (uint8_t)(info_len >> 16);
    buffer[2] = (uint8_t)(info_len >> 8);
    buffer[3] = (uint8_t)(info_len);
    shake256_inc_absorb(&st, buffer, 4);
    if (info && info_len)
        shake256_inc_absorb(&st, info, info_len);
    shake256_inc_finalize(&st);
    shake256_inc_squeeze(out, outlen, &st);
    shake256_inc_ctx_release(&st);
#if defined(__NetBSD__)
    explicit_memset(buffer, 0, sizeof(buffer));
#else
    explicit_bzero(buffer, sizeof(buffer));
#endif
    return 0;
}

static inline status_t generate_nonce(const char* label, uint8_t *out_nonce) {
    if (out_nonce == NULL) {
        LOG_ERROR("%sError: out_nonce cannot be NULL.", label);
        return FAILURE;
    }
    if (randombytes(out_nonce, AES_NONCE_BYTES) != 0) {
        LOG_ERROR("%sError: randombytes.", label);
        return FAILURE;
    }
    return SUCCESS;
}

#endif
