#ifndef ORILINK_DESERIALIZE_H
#define ORILINK_DESERIALIZE_H

#include "orilink/serialize.h"

static inline orilink_protocol_t_status_t orilink_deserialize(const char *label, oritlsf_pool_t *pool, uint8_t* key_aes, uint8_t* nonce, uint32_t *ctr, uint8_t* buffer, size_t len) {
    orilink_protocol_t_status_t result;
    result.r_orilink_protocol_t = NULL;
    result.status = FAILURE;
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

    if (!buffer || len < data_offset) {
        LOG_ERROR("%sBuffer terlalu kecil untuk Mac, Version dan Type Etc. Len: %zu", label, len);
        result.status = FAILURE_OOBUF;
        return result;
    }
    if (len > ORILINK_MAX_PACKET_SIZE) {
        LOG_ERROR("%sorilink_deserialize error. Len: %d, ORILINK_MAX_PACKET_SIZE %d.", label, len, ORILINK_MAX_PACKET_SIZE);
        result.status = FAILURE;
        return result;
    }
    orilink_protocol_t* p = (orilink_protocol_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_protocol_t));
    if (!p) {
        LOG_ERROR("%sFailed to allocate orilink_protocol_t. %s", label, strerror(errno));
        result.status = FAILURE_NOMEM;
        return result;
    }
    LOG_DEBUG("%sAllocating orilink_protocol_t struct: %zu bytes.", label, sizeof(orilink_protocol_t));
    size_t current_buffer_offset = 0;
    //----------------------------------------------------------------------
    // Mac
    //----------------------------------------------------------------------
    memcpy(p->mac, buffer + current_buffer_offset, AES_TAG_BYTES);
    current_buffer_offset += AES_TAG_BYTES;
    //----------------------------------------------------------------------
    // Ctr
    //----------------------------------------------------------------------
    uint32_t data_ctr_be;
    memcpy(&data_ctr_be, buffer + current_buffer_offset, sizeof(uint32_t));
    p->ctr = be32toh(data_ctr_be);
    current_buffer_offset += sizeof(uint32_t);
    //----------------------------------------------------------------------
    // Version
    //----------------------------------------------------------------------
    memcpy(p->version, buffer + current_buffer_offset, ORILINK_VERSION_BYTES);
    current_buffer_offset += ORILINK_VERSION_BYTES;
    //----------------------------------------------------------------------
    // Inc Ctr
    //----------------------------------------------------------------------
    memcpy(&p->inc_ctr, buffer + current_buffer_offset, sizeof(uint8_t));
    current_buffer_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Local Index
    //----------------------------------------------------------------------
    memcpy(&p->local_index, buffer + current_buffer_offset, sizeof(uint8_t));
    current_buffer_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Local Session Index
    //----------------------------------------------------------------------
    memcpy(&p->local_session_index, buffer + current_buffer_offset, sizeof(uint8_t));
    current_buffer_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Local Wot
    //----------------------------------------------------------------------
    memcpy((uint8_t *)&p->local_wot, buffer + current_buffer_offset, sizeof(uint8_t));
    current_buffer_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Id Connection
    //----------------------------------------------------------------------
    uint64_t id_connection_be;
    memcpy(&id_connection_be, buffer + current_buffer_offset, sizeof(uint64_t));
    p->id_connection = be64toh(id_connection_be);
    current_buffer_offset += sizeof(uint64_t);
    //----------------------------------------------------------------------
    // Remote Wot
    //----------------------------------------------------------------------
    memcpy((uint8_t *)&p->remote_wot, buffer + current_buffer_offset, sizeof(uint8_t));
    current_buffer_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Remote Index
    //----------------------------------------------------------------------
    memcpy(&p->remote_index, buffer + current_buffer_offset, sizeof(uint8_t));
    current_buffer_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Remote Session Index
    //----------------------------------------------------------------------
    memcpy(&p->remote_session_index, buffer + current_buffer_offset, sizeof(uint8_t));
    current_buffer_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Type
    //----------------------------------------------------------------------
    memcpy((uint8_t *)&p->type, buffer + current_buffer_offset, sizeof(uint8_t));
    current_buffer_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    // Trycount
    //----------------------------------------------------------------------
    memcpy(&p->trycount, buffer + current_buffer_offset, sizeof(uint8_t));
    current_buffer_offset += sizeof(uint8_t);
    //----------------------------------------------------------------------
    uint8_t key0[HASHES_BYTES];
    memset(key0, 0, HASHES_BYTES);
    if (memcmp(
                key_aes,
                key0,
                HASHES_BYTES
              ) != 0
       )
    {
        const size_t data_len = len - data_offset;
        uint8_t *data = buffer + data_offset;
        uint8_t *decrypted_data = buffer + data_offset;
        if (encrypt_decrypt_256(
                    label,
                    pool,
                    key_aes,
                    nonce,
                    &p->ctr,
                    data,
                    decrypted_data,
                    data_len
                    ) != SUCCESS
           )
        {
            CLOSE_ORILINK_PROTOCOL(pool, &p);
            result.status = FAILURE;
            return result;
        }
    }
    size_t fixed_payload_size = calculate_orilink_payload_fixed_size(label, p->type, false);
    LOG_DEBUG("%sDeserializing type 0x%02x. Current offset: %zu", label, p->type, current_buffer_offset);
    status_t result_pyld = FAILURE;
    switch (p->type) {
        case ORILINK_HELLO1: {
                                 if (current_buffer_offset + fixed_payload_size > len) {
                                     LOG_ERROR("%sBuffer terlalu kecil untuk ORILINK_HELLO1 fixed header.", label);
                                     CLOSE_ORILINK_PROTOCOL(pool, &p);
                                     result.status = FAILURE_OOBUF;
                                     return result;
                                 }
                                 orilink_hello1_t *payload = (orilink_hello1_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_hello1_t));
                                 if (!payload) {
                                     LOG_ERROR("%sFailed to allocate orilink_hello1_t without FAM. %s", label, strerror(errno));
                                     CLOSE_ORILINK_PROTOCOL(pool, &p);
                                     result.status = FAILURE_NOMEM;
                                     return result;
                                 }
                                 p->payload.orilink_hello1 = payload;
                                 result_pyld = orilink_deserialize_hello1(label, p, buffer, len, &current_buffer_offset);
                                 break;
                             }
        case ORILINK_HELLO1_ACK: {
                                     if (current_buffer_offset + fixed_payload_size > len) {
                                         LOG_ERROR("%sBuffer terlalu kecil untuk ORILINK_HELLO1_ACK fixed header.", label);
                                         CLOSE_ORILINK_PROTOCOL(pool, &p);
                                         result.status = FAILURE_OOBUF;
                                         return result;
                                     }
                                     orilink_hello1_ack_t *payload = (orilink_hello1_ack_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_hello1_ack_t));
                                     if (!payload) {
                                         LOG_ERROR("%sFailed to allocate orilink_hello1_ack_t without FAM. %s", label, strerror(errno));
                                         CLOSE_ORILINK_PROTOCOL(pool, &p);
                                         result.status = FAILURE_NOMEM;
                                         return result;
                                     }
                                     p->payload.orilink_hello1_ack = payload;
                                     result_pyld = orilink_deserialize_hello1_ack(label, p, buffer, len, &current_buffer_offset);
                                     break;
                                 }
        case ORILINK_HELLO2: {
                                 if (current_buffer_offset + fixed_payload_size > len) {
                                     LOG_ERROR("%sBuffer terlalu kecil untuk ORILINK_HELLO2 fixed header.", label);
                                     CLOSE_ORILINK_PROTOCOL(pool, &p);
                                     result.status = FAILURE_OOBUF;
                                     return result;
                                 }
                                 orilink_hello2_t *payload = (orilink_hello2_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_hello2_t));
                                 if (!payload) {
                                     LOG_ERROR("%sFailed to allocate orilink_hello2_t without FAM. %s", label, strerror(errno));
                                     CLOSE_ORILINK_PROTOCOL(pool, &p);
                                     result.status = FAILURE_NOMEM;
                                     return result;
                                 }
                                 p->payload.orilink_hello2 = payload;
                                 result_pyld = orilink_deserialize_hello2(label, p, buffer, len, &current_buffer_offset);
                                 break;
                             }
        case ORILINK_HELLO2_ACK: {
                                     if (current_buffer_offset + fixed_payload_size > len) {
                                         LOG_ERROR("%sBuffer terlalu kecil untuk ORILINK_HELLO2_ACK fixed header.", label);
                                         CLOSE_ORILINK_PROTOCOL(pool, &p);
                                         result.status = FAILURE_OOBUF;
                                         return result;
                                     }
                                     orilink_hello2_ack_t *payload = (orilink_hello2_ack_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_hello2_ack_t));
                                     if (!payload) {
                                         LOG_ERROR("%sFailed to allocate orilink_hello2_ack_t without FAM. %s", label, strerror(errno));
                                         CLOSE_ORILINK_PROTOCOL(pool, &p);
                                         result.status = FAILURE_NOMEM;
                                         return result;
                                     }
                                     p->payload.orilink_hello2_ack = payload;
                                     result_pyld = orilink_deserialize_hello2_ack(label, p, buffer, len, &current_buffer_offset);
                                     break;
                                 }
        case ORILINK_HELLO3: {
                                 if (current_buffer_offset + fixed_payload_size > len) {
                                     LOG_ERROR("%sBuffer terlalu kecil untuk ORILINK_HELLO3 fixed header.", label);
                                     CLOSE_ORILINK_PROTOCOL(pool, &p);
                                     result.status = FAILURE_OOBUF;
                                     return result;
                                 }
                                 orilink_hello3_t *payload = (orilink_hello3_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_hello3_t));
                                 if (!payload) {
                                     LOG_ERROR("%sFailed to allocate orilink_hello3_t without FAM. %s", label, strerror(errno));
                                     CLOSE_ORILINK_PROTOCOL(pool, &p);
                                     result.status = FAILURE_NOMEM;
                                     return result;
                                 }
                                 p->payload.orilink_hello3 = payload;
                                 result_pyld = orilink_deserialize_hello3(label, p, buffer, len, &current_buffer_offset);
                                 break;
                             }
        case ORILINK_HELLO3_ACK: {
                                     if (current_buffer_offset + fixed_payload_size > len) {
                                         LOG_ERROR("%sBuffer terlalu kecil untuk ORILINK_HELLO3_ACK fixed header.", label);
                                         CLOSE_ORILINK_PROTOCOL(pool, &p);
                                         result.status = FAILURE_OOBUF;
                                         return result;
                                     }
                                     orilink_hello3_ack_t *payload = (orilink_hello3_ack_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_hello3_ack_t));
                                     if (!payload) {
                                         LOG_ERROR("%sFailed to allocate orilink_hello3_ack_t without FAM. %s", label, strerror(errno));
                                         CLOSE_ORILINK_PROTOCOL(pool, &p);
                                         result.status = FAILURE_NOMEM;
                                         return result;
                                     }
                                     p->payload.orilink_hello3_ack = payload;
                                     result_pyld = orilink_deserialize_hello3_ack(label, p, buffer, len, &current_buffer_offset);
                                     break;
                                 }
        case ORILINK_HELLO4: {
                                 if (current_buffer_offset + fixed_payload_size > len) {
                                     LOG_ERROR("%sBuffer terlalu kecil untuk ORILINK_HELLO4 fixed header.", label);
                                     CLOSE_ORILINK_PROTOCOL(pool, &p);
                                     result.status = FAILURE_OOBUF;
                                     return result;
                                 }
                                 orilink_hello4_t *payload = (orilink_hello4_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_hello4_t));
                                 if (!payload) {
                                     LOG_ERROR("%sFailed to allocate orilink_hello4_t without FAM. %s", label, strerror(errno));
                                     CLOSE_ORILINK_PROTOCOL(pool, &p);
                                     result.status = FAILURE_NOMEM;
                                     return result;
                                 }
                                 p->payload.orilink_hello4 = payload;
                                 result_pyld = orilink_deserialize_hello4(label, p, buffer, len, &current_buffer_offset);
                                 break;
                             }
        case ORILINK_HELLO4_ACK: {
                                     if (current_buffer_offset + fixed_payload_size > len) {
                                         LOG_ERROR("%sBuffer terlalu kecil untuk ORILINK_HELLO4_ACK fixed header.", label);
                                         CLOSE_ORILINK_PROTOCOL(pool, &p);
                                         result.status = FAILURE_OOBUF;
                                         return result;
                                     }
                                     orilink_hello4_ack_t *payload = (orilink_hello4_ack_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_hello4_ack_t));
                                     if (!payload) {
                                         LOG_ERROR("%sFailed to allocate orilink_hello4_ack_t without FAM. %s", label, strerror(errno));
                                         CLOSE_ORILINK_PROTOCOL(pool, &p);
                                         result.status = FAILURE_NOMEM;
                                         return result;
                                     }
                                     p->payload.orilink_hello4_ack = payload;
                                     result_pyld = orilink_deserialize_hello4_ack(label, p, buffer, len, &current_buffer_offset);
                                     break;
                                 }
        case ORILINK_DISCONNECT: {
                                     if (current_buffer_offset + fixed_payload_size > len) {
                                         LOG_ERROR("%sBuffer terlalu kecil untuk ORILINK_DISCONNECT fixed header.", label);
                                         CLOSE_ORILINK_PROTOCOL(pool, &p);
                                         result.status = FAILURE_OOBUF;
                                         return result;
                                     }
                                     orilink_disconnect_t *payload = (orilink_disconnect_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_disconnect_t));
                                     if (!payload) {
                                         LOG_ERROR("%sFailed to allocate orilink_disconnect_t without FAM. %s", label, strerror(errno));
                                         CLOSE_ORILINK_PROTOCOL(pool, &p);
                                         result.status = FAILURE_NOMEM;
                                         return result;
                                     }
                                     p->payload.orilink_disconnect = payload;
                                     result_pyld = orilink_deserialize_disconnect(label, p, buffer, len, &current_buffer_offset);
                                     break;
                                 }
        case ORILINK_DISCONNECT_ACK: {
                                         if (current_buffer_offset + fixed_payload_size > len) {
                                             LOG_ERROR("%sBuffer terlalu kecil untuk ORILINK_DISCONNECT_ACK fixed header.", label);
                                             CLOSE_ORILINK_PROTOCOL(pool, &p);
                                             result.status = FAILURE_OOBUF;
                                             return result;
                                         }
                                         orilink_disconnect_ack_t *payload = (orilink_disconnect_ack_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_disconnect_ack_t));
                                         if (!payload) {
                                             LOG_ERROR("%sFailed to allocate orilink_disconnect_ack_t without FAM. %s", label, strerror(errno));
                                             CLOSE_ORILINK_PROTOCOL(pool, &p);
                                             result.status = FAILURE_NOMEM;
                                             return result;
                                         }
                                         p->payload.orilink_disconnect_ack = payload;
                                         result_pyld = orilink_deserialize_disconnect_ack(label, p, buffer, len, &current_buffer_offset);
                                         break;
                                     }
        case ORILINK_HEARTBEAT: {
                                    if (current_buffer_offset + fixed_payload_size > len) {
                                        LOG_ERROR("%sBuffer terlalu kecil untuk ORILINK_HEARTBEAT fixed header.", label);
                                        CLOSE_ORILINK_PROTOCOL(pool, &p);
                                        result.status = FAILURE_OOBUF;
                                        return result;
                                    }
                                    orilink_heartbeat_t *payload = (orilink_heartbeat_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_heartbeat_t));
                                    if (!payload) {
                                        LOG_ERROR("%sFailed to allocate orilink_heartbeat_t without FAM. %s", label, strerror(errno));
                                        CLOSE_ORILINK_PROTOCOL(pool, &p);
                                        result.status = FAILURE_NOMEM;
                                        return result;
                                    }
                                    p->payload.orilink_heartbeat = payload;
                                    result_pyld = orilink_deserialize_heartbeat(label, p, buffer, len, &current_buffer_offset);
                                    break;
                                }
        case ORILINK_HEARTBEAT_ACK: {
                                        if (current_buffer_offset + fixed_payload_size > len) {
                                            LOG_ERROR("%sBuffer terlalu kecil untuk ORILINK_HEARTBEAT_ACK fixed header.", label);
                                            CLOSE_ORILINK_PROTOCOL(pool, &p);
                                            result.status = FAILURE_OOBUF;
                                            return result;
                                        }
                                        orilink_heartbeat_ack_t *payload = (orilink_heartbeat_ack_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_heartbeat_ack_t));
                                        if (!payload) {
                                            LOG_ERROR("%sFailed to allocate orilink_heartbeat_ack_t without FAM. %s", label, strerror(errno));
                                            CLOSE_ORILINK_PROTOCOL(pool, &p);
                                            result.status = FAILURE_NOMEM;
                                            return result;
                                        }
                                        p->payload.orilink_heartbeat_ack = payload;
                                        result_pyld = orilink_deserialize_heartbeat_ack(label, p, buffer, len, &current_buffer_offset);
                                        break;
                                    }
        case ORILINK_INFO: {
                               if (current_buffer_offset + fixed_payload_size > len) {
                                   LOG_ERROR("%sBuffer terlalu kecil untuk ORILINK_INFO fixed header.", label);
                                   CLOSE_ORILINK_PROTOCOL(pool, &p);
                                   result.status = FAILURE_OOBUF;
                                   return result;
                               }
                               orilink_info_t *payload = (orilink_info_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_info_t));
                               if (!payload) {
                                   LOG_ERROR("%sFailed to allocate orilink_info_t without FAM. %s", label, strerror(errno));
                                   CLOSE_ORILINK_PROTOCOL(pool, &p);
                                   result.status = FAILURE_NOMEM;
                                   return result;
                               }
                               p->payload.orilink_info = payload;
                               result_pyld = orilink_deserialize_info(label, p, buffer, len, &current_buffer_offset);
                               break;
                           }
        case ORILINK_INFO_ACK: {
                                   if (current_buffer_offset + fixed_payload_size > len) {
                                       LOG_ERROR("%sBuffer terlalu kecil untuk ORILINK_INFO_ACK fixed header.", label);
                                       CLOSE_ORILINK_PROTOCOL(pool, &p);
                                       result.status = FAILURE_OOBUF;
                                       return result;
                                   }
                                   orilink_info_ack_t *payload = (orilink_info_ack_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_info_ack_t));
                                   if (!payload) {
                                       LOG_ERROR("%sFailed to allocate orilink_info_ack_t without FAM. %s", label, strerror(errno));
                                       CLOSE_ORILINK_PROTOCOL(pool, &p);
                                       result.status = FAILURE_NOMEM;
                                       return result;
                                   }
                                   p->payload.orilink_info_ack = payload;
                                   result_pyld = orilink_deserialize_info_ack(label, p, buffer, len, &current_buffer_offset);
                                   break;
                               }
        default:
                               LOG_ERROR("%sUnknown protocol type for deserialization: 0x%02x", label, p->type);
                               result.status = FAILURE_OPYLD;
                               CLOSE_ORILINK_PROTOCOL(pool, &p);
                               return result;
    }
    if (result_pyld != SUCCESS) {
        LOG_ERROR("%sPayload deserialization failed with status %d.", label, result_pyld);
        CLOSE_ORILINK_PROTOCOL(pool, &p);
        result.status = FAILURE_OPYLD;
        return result;
    }
    if (current_buffer_offset != len) {
        LOG_ERROR("%sTrailing %zu byte after Orilink payload.", label, len - current_buffer_offset);
        CLOSE_ORILINK_PROTOCOL(pool, &p);
        result.status = FAILURE_OPYLD;
        return result;
    }
    if (memcmp(
                key_aes,
                key0,
                HASHES_BYTES
              ) != 0
       )
    {
        if (p->inc_ctr != 0xFF) {
            if (p->ctr == *(uint32_t *)ctr) {
                increment_ctr(ctr, nonce);
            }
        }
    }
    result.r_orilink_protocol_t = p;
    result.status = SUCCESS;
    LOG_DEBUG("%sorilink_deserialize BERHASIL.", label);
    return result;
}

#endif
