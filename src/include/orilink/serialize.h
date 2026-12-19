#ifndef ORILINK_SERIALIZE_H
#define ORILINK_SERIALIZE_H

#include "ipc/protocol.h"
#include "log.h"
#include "orilink/heartbeat.h"
#include "orilink/heartbeat_ack.h"
#include "orilink/hello1.h"
#include "orilink/hello1_ack.h"
#include "orilink/hello2.h"
#include "orilink/hello2_ack.h"
#include "orilink/hello3.h"
#include "orilink/hello3_ack.h"
#include "orilink/hello4.h"
#include "orilink/hello4_ack.h"
#include "orilink/disconnect.h"
#include "orilink/disconnect_ack.h"
#include "orilink/info.h"
#include "orilink/info_ack.h"
#include "orilink/protocol.h"
#include "utilities.h"
#include <stddef.h>

static inline size_t calculate_orilink_payload_fixed_size(const char *label, orilink_protocol_type_t type, bool plus_header) {
    size_t payload_fixed_size = 0;
    switch (type) {
        case ORILINK_HELLO1: {
                                 payload_fixed_size = sizeof(uint64_t) +
                                     (KEM_PUBLICKEY_BYTES / 2);
                                 break;
                             }
        case ORILINK_HELLO1_ACK: {
                                     payload_fixed_size = sizeof(uint64_t);
                                     break;
                                 }
        case ORILINK_HELLO2: {
                                 payload_fixed_size = sizeof(uint64_t) +
                                     (KEM_PUBLICKEY_BYTES / 2);
                                 break;
                             }
        case ORILINK_HELLO2_ACK: {
                                     payload_fixed_size = sizeof(uint64_t) +
                                         (KEM_CIPHERTEXT_BYTES / 2);
                                     break;
                                 }
        case ORILINK_HELLO3: {
                                 payload_fixed_size = sizeof(uint64_t);
                                 break;
                             }
        case ORILINK_HELLO3_ACK: {
                                     payload_fixed_size = sizeof(uint64_t) +
                                         AES_NONCE_BYTES +
                                         (KEM_CIPHERTEXT_BYTES / 2);
                                     break;
                                 }
        case ORILINK_HELLO4: {
                                 payload_fixed_size = AES_NONCE_BYTES +
                                     sizeof(uint8_t) +
                                     sizeof(uint8_t) +
                                     sizeof(uint8_t) +
                                     sizeof(uint64_t) +
                                     AES_TAG_BYTES;
                                 break;
                             }
        case ORILINK_HELLO4_ACK: {
                                     payload_fixed_size = sizeof(uint8_t) +
                                         sizeof(uint8_t) +
                                         sizeof(uint8_t) +
                                         sizeof(uint64_t) +
                                         AES_TAG_BYTES +
                                         sizeof(uint8_t) +
                                         sizeof(uint8_t) +
                                         sizeof(uint8_t) +
                                         sizeof(uint64_t) +
                                         AES_TAG_BYTES +
                                         SIGN_GENERATE_SIGNATURE_BBYTES;
                                     break;
                                 }
        case ORILINK_DISCONNECT: {
                                     payload_fixed_size = 2 * sizeof(uint64_t);
                                     break;
                                 }
        case ORILINK_DISCONNECT_ACK: {
                                         payload_fixed_size = 2 * sizeof(uint64_t);
                                         break;
                                     }
        case ORILINK_HEARTBEAT: {
                                    payload_fixed_size = sizeof(uint64_t) + sizeof(uint64_t) + DOUBLE_ARRAY_SIZE;
                                    break;
                                }
        case ORILINK_HEARTBEAT_ACK: {
                                        payload_fixed_size = sizeof(uint64_t) + sizeof(uint64_t);
                                        break;
                                    }
        case ORILINK_INFO: {
                               payload_fixed_size = sizeof(uint64_t) + sizeof(uint64_t) + sizeof(uint8_t);
                               break;
                           }
        case ORILINK_INFO_ACK: {
                                   payload_fixed_size = sizeof(uint64_t) + sizeof(uint64_t);
                                   break;
                               }
        default:
                               LOG_ERROR("%sUnknown protocol type: %d", label, type);
                               return 0;
    }
    if (!plus_header) {
        return payload_fixed_size;
    }
    return AES_TAG_BYTES +
        sizeof(uint32_t) +
        ORILINK_VERSION_BYTES +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +

        sizeof(uint64_t) +

        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        payload_fixed_size;
}

static inline size_t_status_t calculate_orilink_payload_size(const char *label, const orilink_protocol_t *p) {
    size_t_status_t result;
    result.r_size_t = 0;
    result.status = FAILURE;
    size_t payload_fixed_size = calculate_orilink_payload_fixed_size(label, p->type, true);
    if (payload_fixed_size == 0) {
        LOG_ERROR("%sInvalid Orilink Payload Size.", label);
        result.status = FAILURE;
        return result;
    }
    size_t payload_dynamic_size = 0;
    result.r_size_t = payload_fixed_size + payload_dynamic_size;
    result.status = SUCCESS;
    return result;
}

static inline ssize_t_status_t orilink_serialize(const char *label, oritlsf_pool_t *pool, uint8_t* key_aes, uint8_t* key_mac, uint8_t* nonce, uint32_t *ctr, const orilink_protocol_t* p, uint8_t **ptr_buffer, size_t buffer_size) {
    ssize_t_status_t result;
    result.r_ssize_t = 0;
    result.status = FAILURE;

    if (!p || !ptr_buffer) {
        return result;
    }
    uint8_t *current_buffer = *ptr_buffer;
    size_t offset = 0;
    //----------------------------------------------------------------------
    // Mac
    //----------------------------------------------------------------------
    if (CHECK_BUFFER_BOUNDS(offset, AES_TAG_BYTES, buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    memset(current_buffer + offset, 0, AES_TAG_BYTES);
    offset += AES_TAG_BYTES;
    //----------------------------------------------------------------------
    // Counter
    //----------------------------------------------------------------------
    if (CHECK_BUFFER_BOUNDS(offset, sizeof(uint32_t), buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    uint32_t pctr = *(uint32_t *)ctr;
    uint32_t ctr_be = htobe32(pctr);
    memcpy(current_buffer + offset, &ctr_be, sizeof(uint32_t));
    offset += sizeof(uint32_t);
    //----------------------------------------------------------------------
    // Version
    //----------------------------------------------------------------------
    if (CHECK_BUFFER_BOUNDS(offset, ORILINK_VERSION_BYTES, buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    memcpy(current_buffer + offset, p->version, ORILINK_VERSION_BYTES);
    offset += ORILINK_VERSION_BYTES;
    //----------------------------------------------------------------------
    // Inc Ctr
    //----------------------------------------------------------------------
    if (CHECK_BUFFER_BOUNDS(offset, sizeof(uint8_t), buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    memcpy(current_buffer + offset, &p->inc_ctr, sizeof(uint8_t));
    offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Local Index
    //----------------------------------------------------------------------
    if (CHECK_BUFFER_BOUNDS(offset, sizeof(uint8_t), buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    memcpy(current_buffer + offset, &p->local_index, sizeof(uint8_t));
    offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Local Session Index
    //----------------------------------------------------------------------
    if (CHECK_BUFFER_BOUNDS(offset, sizeof(uint8_t), buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    memcpy(current_buffer + offset, &p->local_session_index, sizeof(uint8_t));
    offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Local Wot
    //----------------------------------------------------------------------
    if (CHECK_BUFFER_BOUNDS(offset, sizeof(uint8_t), buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    memcpy(current_buffer + offset, (uint8_t *)&p->local_wot, sizeof(uint8_t));
    offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Id Connection
    //----------------------------------------------------------------------
    if (CHECK_BUFFER_BOUNDS(offset, sizeof(uint64_t), buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    uint64_t id_connection_be = htobe64(p->id_connection);
    memcpy(current_buffer + offset, &id_connection_be, sizeof(uint64_t));
    offset += sizeof(uint64_t);
    //----------------------------------------------------------------------
    // Remote Wot
    //----------------------------------------------------------------------
    if (CHECK_BUFFER_BOUNDS(offset, sizeof(uint8_t), buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    memcpy(current_buffer + offset, (uint8_t *)&p->remote_wot, sizeof(uint8_t));
    offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Remote Index
    //----------------------------------------------------------------------
    if (CHECK_BUFFER_BOUNDS(offset, sizeof(uint8_t), buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    memcpy(current_buffer + offset, &p->remote_index, sizeof(uint8_t));
    offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Remote Session Index
    //----------------------------------------------------------------------
    if (CHECK_BUFFER_BOUNDS(offset, sizeof(uint8_t), buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    memcpy(current_buffer + offset, &p->remote_session_index, sizeof(uint8_t));
    offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Type
    //----------------------------------------------------------------------
    if (CHECK_BUFFER_BOUNDS(offset, sizeof(uint8_t), buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    memcpy(current_buffer + offset, (uint8_t *)&p->type, sizeof(uint8_t));
    offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Try Count
    //----------------------------------------------------------------------
    if (CHECK_BUFFER_BOUNDS(offset, sizeof(uint8_t), buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    memcpy(current_buffer + offset, &p->trycount, sizeof(uint8_t));
    offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    status_t result_pyld = FAILURE;
    switch (p->type) {
        case ORILINK_HELLO1:
            result_pyld = orilink_serialize_hello1(label, p->payload.orilink_hello1, current_buffer, buffer_size, &offset);
            break;
        case ORILINK_HELLO1_ACK:
            result_pyld = orilink_serialize_hello1_ack(label, p->payload.orilink_hello1_ack, current_buffer, buffer_size, &offset);
            break;
        case ORILINK_HELLO2:
            result_pyld = orilink_serialize_hello2(label, p->payload.orilink_hello2, current_buffer, buffer_size, &offset);
            break;
        case ORILINK_HELLO2_ACK:
            result_pyld = orilink_serialize_hello2_ack(label, p->payload.orilink_hello2_ack, current_buffer, buffer_size, &offset);
            break;
        case ORILINK_HELLO3:
            result_pyld = orilink_serialize_hello3(label, p->payload.orilink_hello3, current_buffer, buffer_size, &offset);
            break;
        case ORILINK_HELLO3_ACK:
            result_pyld = orilink_serialize_hello3_ack(label, p->payload.orilink_hello3_ack, current_buffer, buffer_size, &offset);
            break;
        case ORILINK_HELLO4:
            result_pyld = orilink_serialize_hello4(label, p->payload.orilink_hello4, current_buffer, buffer_size, &offset);
            break;
        case ORILINK_HELLO4_ACK:
            result_pyld = orilink_serialize_hello4_ack(label, p->payload.orilink_hello4_ack, current_buffer, buffer_size, &offset);
            break;
        case ORILINK_DISCONNECT:
            result_pyld = orilink_serialize_disconnect(label, p->payload.orilink_disconnect, current_buffer, buffer_size, &offset);
            break;
        case ORILINK_DISCONNECT_ACK:
            result_pyld = orilink_serialize_disconnect_ack(label, p->payload.orilink_disconnect_ack, current_buffer, buffer_size, &offset);
            break;
        case ORILINK_HEARTBEAT:
            result_pyld = orilink_serialize_heartbeat(label, p->payload.orilink_heartbeat, current_buffer, buffer_size, &offset);
            break;
        case ORILINK_HEARTBEAT_ACK:
            result_pyld = orilink_serialize_heartbeat_ack(label, p->payload.orilink_heartbeat_ack, current_buffer, buffer_size, &offset);
            break;
        case ORILINK_INFO:
            result_pyld = orilink_serialize_info(label, p->payload.orilink_info, current_buffer, buffer_size, &offset);
            break;
        case ORILINK_INFO_ACK:
            result_pyld = orilink_serialize_info_ack(label, p->payload.orilink_info_ack, current_buffer, buffer_size, &offset);
            break;
        default:
            LOG_ERROR("%sUnknown protocol type for serialization: 0x%02x", label, p->type);
            result.status = FAILURE_OPYLD;
            return result;
    }
    if (result_pyld != SUCCESS) {
        LOG_ERROR("%sPayload serialization failed with status %d.", label, result_pyld);
        result.status = FAILURE_OPYLD;
        return result;
    }
    uint8_t key0[HASHES_BYTES];
    memset(key0, 0, HASHES_BYTES);
    if (memcmp(
                key_aes,
                key0,
                HASHES_BYTES
              ) != 0
       )
    {
        const size_t data_offset = AES_TAG_BYTES +
            sizeof(uint32_t) +
            ORILINK_VERSION_BYTES +
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint8_t) +

            sizeof(uint64_t) +

            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint8_t);

        const size_t data_len = offset - data_offset;
        uint8_t *data = current_buffer + data_offset;
        uint8_t *encrypted_data = current_buffer + data_offset;
        if (encrypt_decrypt_256(
                    label,
                    pool,
                    key_aes,
                    nonce,
                    &pctr,
                    data,
                    encrypted_data,
                    data_len
                    ) != SUCCESS
           )
        {
            result.status = FAILURE;
            return result;
        }
    }
    if (memcmp(
                key_mac,
                key0,
                HASHES_BYTES
              ) != 0
       )
    {
#if defined(ORILINK_DECRYPT_HEADER)
        const size_t header_offset = AES_TAG_BYTES;
        const size_t header_len = sizeof(uint32_t) +
            ORILINK_VERSION_BYTES +
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint8_t);
        uint8_t *header = current_buffer + header_offset;
        uint8_t *encrypted_header = current_buffer + header_offset;
        if (encrypt_decrypt_128(
                    label,
                    pool,
                    key_mac,
                    nonce,
                    &pctr,
                    header,
                    encrypted_header,
                    header_len
                    ) != SUCCESS
           )
        {
            result.status = FAILURE;
            return result;
        }
#endif
        const size_t data_4mac_offset = AES_TAG_BYTES;
        const size_t data_4mac_len = offset - AES_TAG_BYTES;
        uint8_t *data_4mac = current_buffer + data_4mac_offset;
        uint8_t mac[AES_TAG_BYTES];
        calculate_mac(key_mac, data_4mac, mac, data_4mac_len);
        memcpy(current_buffer, mac, AES_TAG_BYTES);
    } else {
        uint8_t rendom_mac[AES_TAG_BYTES];
        generate_fast_salt(rendom_mac, AES_TAG_BYTES);
        memcpy(current_buffer, rendom_mac, AES_TAG_BYTES);
    }
    if (memcmp(
                key_aes,
                key0,
                HASHES_BYTES
              ) != 0
       )
    {
        if (p->inc_ctr != 0xFF) {
            if (pctr == *(uint32_t *)ctr) {
                increment_ctr(ctr, nonce);
            }
        }
    }
    result.r_ssize_t = (ssize_t)offset;
    result.status = SUCCESS;
    return result;
}

#endif
