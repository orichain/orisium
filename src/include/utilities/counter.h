#ifndef UTILITIES_COUNTER_H
#define UTILITIES_COUNTER_H

#include "utilities/crypto.h"

static void increment_ctr(uint32_t *ctr, uint8_t *nonce) {
    if (*ctr == 0xFFFFFFFFUL) {
        *ctr = 0;
        uint8_t carry = 1;
        for (int i = ((int)AES_NONCE_BYTES-(int)1); i >= 0; i--) {
            uint16_t temp_sum = nonce[i] + carry;
            if (temp_sum > 255) {
                nonce[i] = 0;
                carry = 1;
            } else {
                nonce[i] = (uint8_t)temp_sum;
                carry = 0;
                break;
            }
        }
    } else {
        (*ctr)++;
    }
}

static inline void decrement_ctr(uint32_t *ctr, uint8_t *nonce) {
    if (*ctr == 0) {
        *ctr = 0xFFFFFFFFUL;
        uint8_t borrow = 1;
        for (int i = ((int)AES_NONCE_BYTES-(int)1); i >= 0; i--) {
            int16_t temp_diff = nonce[i] - borrow;
            if (temp_diff < 0) {
                nonce[i] = 255;
                borrow = 1;
            } else {
                nonce[i] = (uint8_t)temp_diff;
                borrow = 0;
                break;
            }
        }
    } else {
        (*ctr)--;
    }
}

static inline bool is_1greater_ctr(const char* label, oritlsf_pool_t *pool, uint8_t *data, uint8_t* key_mac, uint8_t *nonce, uint32_t *ctr) {
    uint8_t tmp_nonce[AES_NONCE_BYTES];
    memcpy(tmp_nonce, nonce, AES_NONCE_BYTES);
    uint32_t tmp_ctr = *ctr;
    //----------------------------------------------------------------------
    increment_ctr(&tmp_ctr, tmp_nonce);
    const size_t header_offset = AES_TAG_BYTES;
    const size_t header_len = sizeof(uint32_t) +
        ORILINK_VERSION_BYTES +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t);
    uint8_t *header = data + header_offset;
    uint8_t decripted_header[header_len];
#if defined(ORILINK_DECRYPT_HEADER)
    if (encrypt_decrypt_128(
                label,
                pool,
                key_mac,
                tmp_nonce,
                &tmp_ctr,
                header,
                decripted_header,
                header_len
                ) != SUCCESS
       )
    {
        memset(tmp_nonce, 0, AES_NONCE_BYTES);
        return false;
    }
#else
    memcpy(decripted_header, header, header_len);
#endif
    uint32_t data_ctr_be;
    memcpy(&data_ctr_be, decripted_header, sizeof(uint32_t));
    uint32_t data_ctr = be32toh(data_ctr_be);
    bool islwr = (data_ctr == tmp_ctr);
    //----------------------------------------------------------------------
    memset(tmp_nonce, 0, AES_NONCE_BYTES);
    return islwr;
}

static inline bool is_1lower_equal_ctr(const char* label, oritlsf_pool_t *pool, uint8_t *data, uint8_t* key_mac, uint8_t *nonce, uint32_t *ctr) {
    uint8_t tmp_nonce[AES_NONCE_BYTES];
    memcpy(tmp_nonce, nonce, AES_NONCE_BYTES);
    uint32_t tmp_ctr = *ctr;
    //----------------------------------------------------------------------
    const size_t header_offset = AES_TAG_BYTES;
    const size_t header_len = sizeof(uint32_t) +
        ORILINK_VERSION_BYTES +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t);
    uint8_t *header = data + header_offset;
    uint8_t decripted_header[header_len];
#if defined(ORILINK_DECRYPT_HEADER)
    if (encrypt_decrypt_128(
                label,
                pool,
                key_mac,
                tmp_nonce,
                &tmp_ctr,
                header,
                decripted_header,
                header_len
                ) != SUCCESS
       )
    {
        memset(tmp_nonce, 0, AES_NONCE_BYTES);
        return false;
    }
#else
    memcpy(decripted_header, header, header_len);
#endif
    uint32_t data_ctr_be;
    memcpy(&data_ctr_be, decripted_header, sizeof(uint32_t));
    uint32_t data_ctr = be32toh(data_ctr_be);
    bool issme = (data_ctr == tmp_ctr);
    if (issme) {
        memset(tmp_nonce, 0, AES_NONCE_BYTES);
        return issme;
    }
    decrement_ctr(&tmp_ctr, tmp_nonce);
#if defined(ORILINK_DECRYPT_HEADER)
    if (encrypt_decrypt_128(
                label,
                pool,
                key_mac,
                tmp_nonce,
                &tmp_ctr,
                header,
                decripted_header,
                header_len
                ) != SUCCESS
       )
    {
        memset(tmp_nonce, 0, AES_NONCE_BYTES);
        return false;
    }
#else
    memcpy(decripted_header, header, header_len);
#endif
    memcpy(&data_ctr_be, decripted_header, sizeof(uint32_t));
    data_ctr = be32toh(data_ctr_be);
    bool islwr = (data_ctr == tmp_ctr);
    //----------------------------------------------------------------------
    memset(tmp_nonce, 0, AES_NONCE_BYTES);
    return islwr;
}

static inline bool is_equal_ctr(const char* label, oritlsf_pool_t *pool, uint8_t *data, uint8_t* key_mac, uint8_t *nonce, uint32_t *ctr) {
    uint8_t tmp_nonce[AES_NONCE_BYTES];
    memcpy(tmp_nonce, nonce, AES_NONCE_BYTES);
    uint32_t tmp_ctr = *ctr;
    //----------------------------------------------------------------------
    const size_t header_offset = AES_TAG_BYTES;
    const size_t header_len = sizeof(uint32_t) +
        ORILINK_VERSION_BYTES +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t);
    uint8_t *header = data + header_offset;
    uint8_t decripted_header[header_len];
#if defined(ORILINK_DECRYPT_HEADER)
    if (encrypt_decrypt_128(
                label,
                pool,
                key_mac,
                tmp_nonce,
                &tmp_ctr,
                header,
                decripted_header,
                header_len
                ) != SUCCESS
       )
    {
        memset(tmp_nonce, 0, AES_NONCE_BYTES);
        return false;
    }
#else
    memcpy(decripted_header, header, header_len);
#endif
    uint32_t data_ctr_be;
    memcpy(&data_ctr_be, decripted_header, sizeof(uint32_t));
    uint32_t data_ctr = be32toh(data_ctr_be);
    bool issme = (data_ctr == tmp_ctr);
    //----------------------------------------------------------------------
    memset(tmp_nonce, 0, AES_NONCE_BYTES);
    return issme;
}

static inline bool is_gc_ctr(const char* label, oritlsf_pool_t *pool, uint8_t *data, uint8_t* key_mac, uint8_t *nonce) {
    uint8_t tmp_nonce[AES_NONCE_BYTES];
    memcpy(tmp_nonce, nonce, AES_NONCE_BYTES);
    uint32_t tmp_ctr = 0xffffffff;
    //----------------------------------------------------------------------
    const size_t header_offset = AES_TAG_BYTES;
    const size_t header_len = sizeof(uint32_t) +
        ORILINK_VERSION_BYTES +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t);
    uint8_t *header = data + header_offset;
    uint8_t decripted_header[header_len];
#if defined(ORILINK_DECRYPT_HEADER)
    if (encrypt_decrypt_128(
                label,
                pool,
                key_mac,
                tmp_nonce,
                &tmp_ctr,
                header,
                decripted_header,
                header_len
                ) != SUCCESS
       )
    {
        memset(tmp_nonce, 0, AES_NONCE_BYTES);
        return false;
    }
#else
    memcpy(decripted_header, header, header_len);
#endif
    uint32_t data_ctr_be;
    memcpy(&data_ctr_be, decripted_header, sizeof(uint32_t));
    uint32_t data_ctr = be32toh(data_ctr_be);
    bool issme = (data_ctr == tmp_ctr);
    //----------------------------------------------------------------------
    memset(tmp_nonce, 0, AES_NONCE_BYTES);
    return issme;
}

static inline bool is_1lower_ctr(const char* label, oritlsf_pool_t *pool, uint8_t *data, uint8_t* key_mac, uint8_t *nonce, uint32_t *ctr) {
    uint8_t tmp_nonce[AES_NONCE_BYTES];
    memcpy(tmp_nonce, nonce, AES_NONCE_BYTES);
    uint32_t tmp_ctr = *ctr;
    //----------------------------------------------------------------------
    decrement_ctr(&tmp_ctr, tmp_nonce);
    const size_t header_offset = AES_TAG_BYTES;
    const size_t header_len = sizeof(uint32_t) +
        ORILINK_VERSION_BYTES +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t);
    uint8_t *header = data + header_offset;
    uint8_t decripted_header[header_len];
#if defined(ORILINK_DECRYPT_HEADER)
    if (encrypt_decrypt_128(
                label,
                pool,
                key_mac,
                tmp_nonce,
                &tmp_ctr,
                header,
                decripted_header,
                header_len
                ) != SUCCESS
       )
    {
        memset(tmp_nonce, 0, AES_NONCE_BYTES);
        return false;
    }
#else
    memcpy(decripted_header, header, header_len);
#endif
    uint32_t data_ctr_be;
    memcpy(&data_ctr_be, decripted_header, sizeof(uint32_t));
    uint32_t data_ctr = be32toh(data_ctr_be);
    bool islwr = (data_ctr == tmp_ctr);
    //----------------------------------------------------------------------
    memset(tmp_nonce, 0, AES_NONCE_BYTES);
    return islwr;
}

#endif
