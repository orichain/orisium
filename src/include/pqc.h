#ifndef PQC_H
#define PQC_H

#include <mlkem/mlkem.h>
#include <stddef.h>
#include <stdint.h>

#define KEM_PUBLICKEY_BYTES MLKEM1024_EK_BYTES
#define KEM_PRIVATEKEY_BYTES MLKEM1024_DK_BYTES
#define KEM_CIPHERTEXT_BYTES MLKEM1024_CT_BYTES
#define KEM_SHAREDSECRET_BYTES MLKEM1024_SS_BYTES
#define KEM_GENERATE_KEYPAIR mlkem1024_keypair
#define KEM_ENCODE_SHAREDSECRET mlkem1024_encaps
#define KEM_DECODE_SHAREDSECRET mlkem1024_decaps

/* SQIsign level 1. These sizes are checked against the orisign API in pqc.c. */
#define SIGN_PUBLICKEY_BYTES 65
#define SIGN_PRIVATEKEY_BYTES 353
#define SIGN_GENERATE_SIGNATURE_BBYTES 180

int SIGN_GENERATE_KEYPAIR(uint8_t *pk, uint8_t *sk);
int SIGN_GENERATE_SIGNATURE(uint8_t *sig, size_t *siglen,
        const uint8_t *message, size_t message_len, const uint8_t *sk);
int SIGN_VERIFY_SIGNATURE(const uint8_t *sig, size_t siglen,
        const uint8_t *message, size_t message_len, const uint8_t *pk);

#endif
