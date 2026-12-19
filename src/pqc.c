#include "pqc.h"
#include <api.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(KEM_PUBLICKEY_BYTES == 1568 && KEM_PRIVATEKEY_BYTES == 3168 &&
        KEM_CIPHERTEXT_BYTES == 1568 && KEM_SHAREDSECRET_BYTES == 32,
        "ML-KEM-1024 sizes used by IPC, Orilink, and node key records");
_Static_assert(SIGN_PUBLICKEY_BYTES == CRYPTO_PUBLICKEYBYTES, "SQIsign public key size");
_Static_assert(SIGN_PRIVATEKEY_BYTES == CRYPTO_SECRETKEYBYTES, "SQIsign private key size");
_Static_assert(SIGN_GENERATE_SIGNATURE_BBYTES == CRYPTO_BYTES, "SQIsign signature size");

int SIGN_GENERATE_KEYPAIR(uint8_t *pk, uint8_t *sk) {
    return sqisign_keypair(pk, sk);
}

int SIGN_GENERATE_SIGNATURE(uint8_t *sig, size_t *siglen,
        const uint8_t *message, size_t message_len, const uint8_t *sk) {
    if (!siglen) {
        return -1;
    }
    *siglen = 0;
    if (!sig || !sk || (!message && message_len != 0) ||
            message_len > SIZE_MAX - SIGN_GENERATE_SIGNATURE_BBYTES - CRYPTO_PUBLICKEYBYTES) {
        return -1;
    }

    /* Latest orisign signatures are not unique per encoding; bind the
     * signature to this signer by signing pk || message (unique
     * pk||payload). The first CRYPTO_PUBLICKEYBYTES bytes of sk are
     * the public key (see orisign api.h). */
    size_t signed_len = CRYPTO_PUBLICKEYBYTES + message_len;
    uint8_t *signed_msg = malloc(signed_len);
    if (!signed_msg) {
        return -1;
    }
    memcpy(signed_msg, sk, CRYPTO_PUBLICKEYBYTES);
    if (message_len != 0) memcpy(signed_msg + CRYPTO_PUBLICKEYBYTES, message, message_len);

    /* orisign writes signature || signed message; Orisium stores only the signature. */
    size_t attached_len = SIGN_GENERATE_SIGNATURE_BBYTES + signed_len;
    uint8_t *attached = malloc(attached_len);
    if (!attached) { free(signed_msg); return -1; }

    unsigned long long written = 0;
    int result = sqisign_sign(attached, &written, signed_msg, signed_len, sk);
    if (result == 0 && written == attached_len) {
        memcpy(sig, attached, SIGN_GENERATE_SIGNATURE_BBYTES);
        *siglen = SIGN_GENERATE_SIGNATURE_BBYTES;
    } else {
        result = -1;
    }
    free(attached);
    free(signed_msg);
    return result;
}

int SIGN_VERIFY_SIGNATURE(const uint8_t *sig, size_t siglen,
        const uint8_t *message, size_t message_len, const uint8_t *pk) {
    if (!sig || !pk || (!message && message_len != 0) ||
            message_len > SIZE_MAX - CRYPTO_PUBLICKEYBYTES) {
        return -1;
    }

    /* Reconstruct the pk || message signed by SIGN_GENERATE_SIGNATURE. */
    size_t signed_len = CRYPTO_PUBLICKEYBYTES + message_len;
    uint8_t *signed_msg = malloc(signed_len);
    if (!signed_msg) {
        return -1;
    }
    memcpy(signed_msg, pk, CRYPTO_PUBLICKEYBYTES);
    if (message_len != 0) memcpy(signed_msg + CRYPTO_PUBLICKEYBYTES, message, message_len);

    int result = sqisign_verify(signed_msg, signed_len, sig, siglen, pk);
    free(signed_msg);
    return result;
}
