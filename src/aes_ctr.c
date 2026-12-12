#include "utilities.h"
#include <limits.h>
#include <openssl/evp.h>

static status_t encrypt_decrypt_ctr(const char *label, oritlsf_pool_t *pool,
        const EVP_CIPHER *cipher, const uint8_t *key, const uint8_t *nonce,
        uint32_t ctr, const uint8_t *data, uint8_t *output, size_t data_len) {
    if (data_len > INT_MAX) {
        LOG_ERROR("%sAES-CTR input is too large.", label);
        return FAILURE;
    }

    uint8_t *keystream = oritlsf_calloc(__FILE__, __LINE__, pool, 1, data_len);
    if (!keystream) {
        LOG_ERROR("%sError calloc keystream_buffer for encryption/decryption: %s", label, strerror(errno));
        return FAILURE;
    }

    /* Keep the existing nonce || packet counter (LE) || block counter (BE, starts at zero). */
    uint8_t iv[AES_IV_BYTES + sizeof(uint32_t)] = {0};
    uint32_t ctr_le = htole32(ctr);
    memcpy(iv, nonce, AES_NONCE_BYTES);
    memcpy(iv + AES_NONCE_BYTES, &ctr_le, sizeof(ctr_le));

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int written = 0;
    int final_len = 0;
    uint8_t final_block[EVP_MAX_BLOCK_LENGTH];
    bool ok = ctx &&
        EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv) == 1 &&
        EVP_EncryptUpdate(ctx, keystream, &written, keystream, (int)data_len) == 1 &&
        written == (int)data_len &&
        EVP_EncryptFinal_ex(ctx, final_block, &final_len) == 1 &&
        final_len == 0;
    EVP_CIPHER_CTX_free(ctx);

    if (!ok) {
        oritlsf_free(pool, (void **)&keystream);
        LOG_ERROR("%sAES-CTR failed.", label);
        return FAILURE;
    }
    for (size_t i = 0; i < data_len; i++) {
        output[i] = data[i] ^ keystream[i];
    }
    oritlsf_free(pool, (void **)&keystream);
    return SUCCESS;
}

status_t encrypt_decrypt_256(const char *label, oritlsf_pool_t *pool,
        uint8_t *key_aes, uint8_t *nonce, uint32_t *ctr, uint8_t *data,
        uint8_t *encrypted_decrypted_data, size_t data_len) {
    return encrypt_decrypt_ctr(label, pool, EVP_aes_256_ctr(), key_aes, nonce,
            *ctr, data, encrypted_decrypted_data, data_len);
}

status_t encrypt_decrypt_128(const char *label, oritlsf_pool_t *pool,
        uint8_t *key_aes, uint8_t *nonce, uint32_t *ctr, uint8_t *data,
        uint8_t *encrypted_decrypted_data, size_t data_len) {
    return encrypt_decrypt_ctr(label, pool, EVP_aes_128_ctr(), key_aes, nonce,
            *ctr, data, encrypted_decrypted_data, data_len);
}
