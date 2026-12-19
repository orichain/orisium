#ifndef ORILINK_HELLO4_ACK_H
#define ORILINK_HELLO4_ACK_H

#include "log.h"
#include "orilink/protocol.h"
#include "types.h"
#include "utilities.h"

enum {
    ORILINK_AB_AUTH_MESSAGE_SIZE = sizeof("ORILINK-AB-AUTH") - 1 + KEM_SHAREDSECRET_BYTES + sizeof(uint64_t)
};

static inline size_t orilink_ab_auth_message(uint8_t *message, const uint8_t *shared_secret, uint64_t id_connection) {
    size_t offset = 0;
    memcpy(message + offset, "ORILINK-AB-AUTH", sizeof("ORILINK-AB-AUTH") - 1);
    offset += sizeof("ORILINK-AB-AUTH") - 1;
    memcpy(message + offset, shared_secret, KEM_SHAREDSECRET_BYTES);
    offset += KEM_SHAREDSECRET_BYTES;
    const uint64_t id_connection_be = htobe64(id_connection);
    memcpy(message + offset, &id_connection_be, sizeof(id_connection_be));
    offset += sizeof(id_connection_be);
    return offset;
}

static inline status_t orilink_serialize_hello4_ack(const char *label, const orilink_hello4_ack_t* payload, uint8_t* current_buffer, size_t buffer_size, size_t* offset) {
    if (!payload || !current_buffer || !offset) {
        LOG_ERROR("%sInvalid input pointers.", label);
        return FAILURE;
    }
    size_t current_offset_local = *offset;
    if (CHECK_BUFFER_BOUNDS(
                current_offset_local,
                sizeof(uint8_t) +
                sizeof(uint8_t) +
                sizeof(uint8_t) +
                sizeof(uint64_t) +
                AES_TAG_BYTES,
                buffer_size
                ) != SUCCESS
       ) return FAILURE_OOBUF;
    memcpy(current_buffer + current_offset_local, payload->encrypted_remote_identity,
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint64_t) +
            AES_TAG_BYTES
          );
    current_offset_local +=
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint64_t) +
        AES_TAG_BYTES;
    if (CHECK_BUFFER_BOUNDS(
                current_offset_local,
                sizeof(uint8_t) +
                sizeof(uint8_t) +
                sizeof(uint8_t) +
                sizeof(uint64_t) +
                AES_TAG_BYTES,
                buffer_size
                ) != SUCCESS
       ) return FAILURE_OOBUF;
    memcpy(current_buffer + current_offset_local, payload->encrypted_local_identity,
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint64_t) +
            AES_TAG_BYTES
          );
    current_offset_local +=
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint64_t) +
        AES_TAG_BYTES;
    if (CHECK_BUFFER_BOUNDS(current_offset_local, SIGN_GENERATE_SIGNATURE_BBYTES, buffer_size) != SUCCESS) {
        return FAILURE_OOBUF;
    }
    memcpy(current_buffer + current_offset_local, payload->ab_signature, SIGN_GENERATE_SIGNATURE_BBYTES);
    current_offset_local += SIGN_GENERATE_SIGNATURE_BBYTES;
    *offset = current_offset_local;
    return SUCCESS;
}

static inline status_t orilink_deserialize_hello4_ack(const char *label, orilink_protocol_t *p, const uint8_t *buffer, size_t total_buffer_len, size_t *offset_ptr) {
    if (!p || !buffer || !offset_ptr || !p->payload.orilink_hello4_ack) {
        LOG_ERROR("%sInvalid input pointers.", label);
        return FAILURE;
    }
    size_t current_offset = *offset_ptr;
    const uint8_t *cursor = buffer + current_offset;
    orilink_hello4_ack_t *payload = p->payload.orilink_hello4_ack;
    if (current_offset +
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint64_t) +
            AES_TAG_BYTES
            >
            total_buffer_len
       )
    {
        LOG_ERROR("%sOut of bounds reading encrypted_remote_identity.", label);
        return FAILURE_OOBUF;
    }
    memcpy(payload->encrypted_remote_identity, cursor,
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint64_t) +
            AES_TAG_BYTES
          );
    cursor +=
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint64_t) +
        AES_TAG_BYTES;
    current_offset +=
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint64_t) +
        AES_TAG_BYTES;
    if (current_offset +
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint64_t) +
            AES_TAG_BYTES
            >
            total_buffer_len
       )
    {
        LOG_ERROR("%sOut of bounds reading encrypted_local_identity.", label);
        return FAILURE_OOBUF;
    }
    memcpy(payload->encrypted_local_identity, cursor,
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint64_t) +
            AES_TAG_BYTES
          );
    cursor +=
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint64_t) +
        AES_TAG_BYTES;
    current_offset +=
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint64_t) +
        AES_TAG_BYTES;
    if (current_offset + SIGN_GENERATE_SIGNATURE_BBYTES > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading ab_signature.", label);
        return FAILURE_OOBUF;
    }
    memcpy(payload->ab_signature, cursor, SIGN_GENERATE_SIGNATURE_BBYTES);
    cursor += SIGN_GENERATE_SIGNATURE_BBYTES;
    current_offset += SIGN_GENERATE_SIGNATURE_BBYTES;
    *offset_ptr = current_offset;
    return SUCCESS;
}

static inline orilink_protocol_t_status_t orilink_prepare_cmd_hello4_ack(
        const char *label,
        oritlsf_pool_t *pool,
        uint8_t inc_ctr,
        worker_type_t remote_wot,
        uint8_t remote_index,
        uint8_t remote_session_index,
        worker_type_t local_wot,
        uint8_t local_index,
        uint8_t local_session_index,
        uint64_t id_connection,
        uint8_t *encrypted_remote_identity,
        uint8_t *encrypted_local_identity,
        const uint8_t *ab_signature,
        uint8_t trycount
        )
{
    orilink_protocol_t_status_t result;
    result.r_orilink_protocol_t = (orilink_protocol_t *)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_protocol_t));
    result.status = FAILURE;
    if (!result.r_orilink_protocol_t) {
        LOG_ERROR("%sFailed to allocate orilink_protocol_t. %s", label, strerror(errno));
        return result;
    }
    result.r_orilink_protocol_t->version[0] = ORILINK_VERSION_MAJOR;
    result.r_orilink_protocol_t->version[1] = ORILINK_VERSION_MINOR;
    result.r_orilink_protocol_t->inc_ctr = inc_ctr;
    result.r_orilink_protocol_t->remote_wot = remote_wot;
    result.r_orilink_protocol_t->remote_index = remote_index;
    result.r_orilink_protocol_t->remote_session_index = remote_session_index;
    result.r_orilink_protocol_t->local_wot = local_wot;
    result.r_orilink_protocol_t->local_index = local_index;
    result.r_orilink_protocol_t->local_session_index = local_session_index;
    result.r_orilink_protocol_t->id_connection = id_connection;
    result.r_orilink_protocol_t->trycount = trycount;
    result.r_orilink_protocol_t->type = ORILINK_HELLO4_ACK;
    orilink_hello4_ack_t *payload = (orilink_hello4_ack_t *)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_hello4_ack_t));
    if (!payload) {
        LOG_ERROR("%sFailed to allocate orilink_hello4_ack_t payload. %s", label, strerror(errno));
        CLOSE_ORILINK_PROTOCOL(pool, &result.r_orilink_protocol_t);
        return result;
    }
    memcpy(payload->encrypted_remote_identity, encrypted_remote_identity,
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint64_t) +
            AES_TAG_BYTES
          );
    memcpy(payload->encrypted_local_identity, encrypted_local_identity,
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint64_t) +
            AES_TAG_BYTES
          );
    memcpy(payload->ab_signature, ab_signature, SIGN_GENERATE_SIGNATURE_BBYTES);
    result.r_orilink_protocol_t->payload.orilink_hello4_ack = payload;
    result.status = SUCCESS;
    return result;
}


#endif
