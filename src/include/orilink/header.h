#ifndef ORILINK_HEADER_H
#define ORILINK_HEADER_H

#include "orilink/protocol.h"
#include "utilities.h"

static inline status_t orilink_check_mac(const char *label, uint8_t* key_mac, orilink_raw_protocol_t *r) {
    uint8_t key0[HASHES_BYTES];
    memset(key0, 0, HASHES_BYTES);
    if (memcmp(
                key_mac,
                key0,
                HASHES_BYTES
              ) != 0
       )
    {
        uint8_t *data_4mac = r->recv_buffer;
        const size_t data_offset = AES_TAG_BYTES;
        size_t data_len = r->n - AES_TAG_BYTES;
        uint8_t *data = r->recv_buffer + data_offset;
        if (compare_mac(
                    key_mac,
                    data,
                    data_len,
                    data_4mac
                    ) != SUCCESS
           )
        {
            LOG_ERROR("%sOrilink Mac mismatch!", label);
            return FAILURE_MACMSMTCH;
        }
    }
    return SUCCESS;
}

static inline status_t orilink_read_header(
        const char *label,
        oritlsf_pool_t *pool,
        uint8_t* key_mac,
        uint8_t* nonce,
        uint32_t* ctr,
        orilink_raw_protocol_t *r
        )
{
    size_t current_offset = 0;
    size_t total_buffer_len = (size_t)r->n;
    uint8_t *cursor = r->recv_buffer + current_offset;
#if defined(ORILINK_DECRYPT_HEADER)
    uint8_t key0[HASHES_BYTES];
    memset(key0, 0, HASHES_BYTES);
    if (memcmp(
                key_mac,
                key0,
                HASHES_BYTES
              ) != 0
       )
    {
        const size_t header_offset = AES_TAG_BYTES;
        const size_t header_len = sizeof(uint32_t) +
            ORILINK_VERSION_BYTES +
            sizeof(uint8_t) +
            sizeof(uint8_t) +
            sizeof(uint8_t);
        uint8_t *header = cursor + header_offset;
        uint8_t *decripted_header = cursor + header_offset;
        if (encrypt_decrypt_128(
                    label,
                    pool,
                    key_mac,
                    nonce,
                    ctr,
                    header,
                    decripted_header,
                    header_len
                    ) != SUCCESS
           )
        {
            return FAILURE;
        }
    }
#endif
    //----------------------------------------------------------------------
    // Mac
    //----------------------------------------------------------------------
    if (current_offset + AES_TAG_BYTES > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading mac.", label);
        return FAILURE_OOBUF;
    }
    memcpy(r->mac, cursor, AES_TAG_BYTES);
    cursor += AES_TAG_BYTES;
    current_offset += AES_TAG_BYTES;
    //----------------------------------------------------------------------
    // Ctr
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint32_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading ctr.", label);
        return FAILURE_OOBUF;
    }
    uint32_t ctr_be;
    memcpy(&ctr_be, cursor, sizeof(uint32_t));
    r->ctr = be32toh(ctr_be);
    cursor += sizeof(uint32_t);
    current_offset += sizeof(uint32_t);
    //----------------------------------------------------------------------
    // Version
    //----------------------------------------------------------------------
    if (current_offset + ORILINK_VERSION_BYTES > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading version.", label);
        return FAILURE_OOBUF;
    }
    memcpy(r->version, cursor, ORILINK_VERSION_BYTES);
    cursor += ORILINK_VERSION_BYTES;
    current_offset += ORILINK_VERSION_BYTES;
    //----------------------------------------------------------------------
    // Inc Ctr
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading inc_ctr.", label);
        return FAILURE_OOBUF;
    }
    memcpy(&r->inc_ctr, cursor, sizeof(uint8_t));
    cursor += sizeof(uint8_t);
    current_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Local Index
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading local_index.", label);
        return FAILURE_OOBUF;
    }
    memcpy(&r->local_index, cursor, sizeof(uint8_t));
    cursor += sizeof(uint8_t);
    current_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Local Session Index
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading local_session_index.", label);
        return FAILURE_OOBUF;
    }
    memcpy(&r->local_session_index, cursor, sizeof(uint8_t));
    cursor += sizeof(uint8_t);
    current_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Local Wot
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading local_wot.", label);
        return FAILURE_OOBUF;
    }
    memcpy((uint8_t *)&r->local_wot, cursor, sizeof(uint8_t));
    cursor += sizeof(uint8_t);
    current_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Id Connection
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint64_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading id_connection.", label);
        return FAILURE_OOBUF;
    }
    uint64_t id_connection_be;
    memcpy(&id_connection_be, cursor, sizeof(uint64_t));
    r->id_connection = be64toh(id_connection_be);
    cursor += sizeof(uint64_t);
    current_offset += sizeof(uint64_t);
    //----------------------------------------------------------------------
    // Remote Wot
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading remote_wot.", label);
        return FAILURE_OOBUF;
    }
    memcpy((uint8_t *)&r->remote_wot, cursor, sizeof(uint8_t));
    cursor += sizeof(uint8_t);
    current_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Remote Index
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading remote_index.", label);
        return FAILURE_OOBUF;
    }
    memcpy(&r->remote_index, cursor, sizeof(uint8_t));
    cursor += sizeof(uint8_t);
    current_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Remote Session Index
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading remote_session_index.", label);
        return FAILURE_OOBUF;
    }
    memcpy(&r->remote_session_index, cursor, sizeof(uint8_t));
    cursor += sizeof(uint8_t);
    current_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Type
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading type.", label);
        return FAILURE_OOBUF;
    }
    memcpy((uint8_t *)&r->type, cursor, sizeof(uint8_t));
    cursor += sizeof(uint8_t);
    current_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Trycount
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading trycount.", label);
        return FAILURE_OOBUF;
    }
    memcpy(&r->trycount, cursor, sizeof(uint8_t));
    //----------------------------------------------------------------------
    return SUCCESS;
}

static inline status_t orilink_read_cleartext_header(
        const char *label,
        orilink_raw_protocol_t *r
        )
{
    size_t current_offset = 0;
    size_t total_buffer_len = (size_t)r->n;
    uint8_t *cursor = r->recv_buffer + current_offset;
    //----------------------------------------------------------------------
    // Mac
    //----------------------------------------------------------------------
    if (current_offset + AES_TAG_BYTES > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading mac.", label);
        return FAILURE_OOBUF;
    }
    cursor += AES_TAG_BYTES;
    current_offset += AES_TAG_BYTES;
    //----------------------------------------------------------------------
    // Ctr
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint32_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading ctr.", label);
        return FAILURE_OOBUF;
    }
    cursor += sizeof(uint32_t);
    current_offset += sizeof(uint32_t);
    //----------------------------------------------------------------------
    // Version
    //----------------------------------------------------------------------
    if (current_offset + ORILINK_VERSION_BYTES > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading version.", label);
        return FAILURE_OOBUF;
    }
    cursor += ORILINK_VERSION_BYTES;
    current_offset += ORILINK_VERSION_BYTES;
    //----------------------------------------------------------------------
    // Inc Ctr
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading inc_ctr.", label);
        return FAILURE_OOBUF;
    }
    cursor += sizeof(uint8_t);
    current_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Local Index
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading local_index.", label);
        return FAILURE_OOBUF;
    }
    cursor += sizeof(uint8_t);
    current_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Local Session Index
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading local_session_index.", label);
        return FAILURE_OOBUF;
    }
    cursor += sizeof(uint8_t);
    current_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Local Wot
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading local_wot.", label);
        return FAILURE_OOBUF;
    }
    memcpy((uint8_t *)&r->local_wot, cursor, sizeof(uint8_t));
    cursor += sizeof(uint8_t);
    current_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Id Connection
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint64_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading id_connection.", label);
        return FAILURE_OOBUF;
    }
    uint64_t id_connection_be;
    memcpy(&id_connection_be, cursor, sizeof(uint64_t));
    r->id_connection = be64toh(id_connection_be);
    cursor += sizeof(uint64_t);
    current_offset += sizeof(uint64_t);
    //----------------------------------------------------------------------
    // Remote Wot
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading remote_wot.", label);
        return FAILURE_OOBUF;
    }
    memcpy((uint8_t *)&r->remote_wot, cursor, sizeof(uint8_t));
    cursor += sizeof(uint8_t);
    current_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Remote Index
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading remote_index.", label);
        return FAILURE_OOBUF;
    }
    memcpy(&r->remote_index, cursor, sizeof(uint8_t));
    cursor += sizeof(uint8_t);
    current_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Remote Session Index
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading remote_session_index.", label);
        return FAILURE_OOBUF;
    }
    memcpy(&r->remote_session_index, cursor, sizeof(uint8_t));
    cursor += sizeof(uint8_t);
    current_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Type
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading type.", label);
        return FAILURE_OOBUF;
    }
    memcpy((uint8_t *)&r->type, cursor, sizeof(uint8_t));
    cursor += sizeof(uint8_t);
    current_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Trycount
    //----------------------------------------------------------------------
    if (current_offset + sizeof(uint8_t) > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading trycount.", label);
        return FAILURE_OOBUF;
    }
    memcpy(&r->trycount, cursor, sizeof(uint8_t));
    //----------------------------------------------------------------------
    return SUCCESS;
}

#endif
