#ifndef IPC_SERIALIZE_H
#define IPC_SERIALIZE_H

#include "ipc/master_logic_idconn.h"
#include "ipc/master_logic_listab.h"
#include "ipc/master_logic_timesync.h"
#include "ipc/master_worker_hello1_ack.h"
#include "ipc/master_worker_hello2_ack.h"
#include "ipc/master_worker_info.h"
#include "ipc/master_worker_info_jabatan.h"
#include "ipc/protocol.h"
#include "ipc/udp_data.h"
#include "ipc/udp_data_ack.h"
#include "ipc/worker_master_heartbeat.h"
#include "ipc/worker_master_hello1.h"
#include "ipc/worker_master_hello2.h"
#include "ipc/worker_master_info.h"
#include "ipc/worker_master_disconnect.h"
#include "ipc/worker_master_info_jabatan.h"
#include "ipc/worker_worker_data.h"
#include "ipc/worker_worker_info.h"
#include "ipc/worker_worker_info_jabatan.h"
#include "ipc/jabatan_jobdesk.h"
#include "ipc/logic_logic_timesync.h"
#include "ipc/logic_logic_listab.h"
#include "ipc/logic_master_listab.h"
#include "ipc/logic_master_timesync.h"
#include "ipc/logic_cow_connect.h"
#include "log.h"
#include "utilities.h"
#include <stdbool.h>
#include <stddef.h>

static inline size_t calculate_ipc_payload_fixed_size(const char *label, ipc_protocol_type_t type, bool plus_header) {
    size_t payload_fixed_size = 0;
    switch (type) {
        case IPC_MASTER_WORKER_INFO: {
                                         payload_fixed_size = sizeof(uint8_t);
                                         break;
                                     }
        case IPC_WORKER_MASTER_INFO: {
                                         payload_fixed_size = sizeof(uint8_t) + sizeof(uint8_t);
                                         break;
                                     }
        case IPC_WORKER_MASTER_DISCONNECT: {
                                               payload_fixed_size = IPC_WORKER_MASTER_DISCONNECT_SIZE;
                                               break;
                                           }
        case IPC_WORKER_MASTER_INFO_JABATAN: {
                                         payload_fixed_size = sizeof(uint8_t) + sizeof(uint8_t);
                                         break;
                                     }
        case IPC_WORKER_WORKER_INFO: {
                                         payload_fixed_size = sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t);
                                         break;
                                     }
        case IPC_WORKER_WORKER_DATA: {
                                         payload_fixed_size = sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint16_t);
                                         break;
                                     }
        case IPC_WORKER_WORKER_INFO_JABATAN: {
                                         payload_fixed_size = sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t);
                                         break;
                                     }
        case IPC_JABATAN_JOBDESK: {
                                         payload_fixed_size = sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t);
                                         break;
                                     }
        case IPC_LOGIC_LOGIC_TIMESYNC: {
                                         payload_fixed_size = sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t);
                                         break;
                                     }
        case IPC_LOGIC_LOGIC_LISTAB: {
                                         payload_fixed_size = IPC_LOGIC_LOGIC_LISTAB_SIZE;
                                         break;
                                     }
        case IPC_LOGIC_MASTER_LISTAB: {
                                          payload_fixed_size = IPC_LOGIC_MASTER_LISTAB_SIZE;
                                          break;
                                      }
        case IPC_LOGIC_MASTER_TIMESYNC: {
                                           payload_fixed_size = IPC_LOGIC_MASTER_TIMESYNC_SIZE;
                                           break;
                                       }
        case IPC_LOGIC_COW_SESSION: {
                                         payload_fixed_size = IPC_LOGIC_COW_SESSION_SIZE;
                                         break;
                                     }
        case IPC_MASTER_LOGIC_IDCONN: {
                                          payload_fixed_size = IPC_MASTER_LOGIC_IDCONN_SIZE;
                                          break;
                                      }
        case IPC_MASTER_LOGIC_TIMESYNC: {
                                           payload_fixed_size = IPC_MASTER_LOGIC_TIMESYNC_SIZE;
                                           break;
                                       }
        case IPC_MASTER_LOGIC_LISTAB: {
                                         payload_fixed_size = IPC_MASTER_LOGIC_LISTAB_FIXED_SIZE;
                                         break;
                                     }
        case IPC_MASTER_WORKER_INFO_JABATAN: {
                                                 payload_fixed_size = IPC_MASTER_WORKER_INFO_JABATAN_SIZE;
                                                 break;
                                             }
        case IPC_WORKER_MASTER_HEARTBEAT: {
                                              payload_fixed_size = DOUBLE_ARRAY_SIZE;
                                              break;
                                          }
        case IPC_UDP_DATA: {
                               payload_fixed_size = sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + SOCKADDR_IN6_SIZE + sizeof(uint16_t);
                               break;
                           }
        case IPC_UDP_DATA_ACK: {
                                   payload_fixed_size = sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t);
                                   break;
                               }
        case IPC_WORKER_MASTER_HELLO1: {
                                           payload_fixed_size = KEM_PUBLICKEY_BYTES;
                                           break;
                                       }
        case IPC_WORKER_MASTER_HELLO2: {
                                           payload_fixed_size = AES_NONCE_BYTES + sizeof(uint8_t) + sizeof(uint8_t) + AES_TAG_BYTES;
                                           break;
                                       }
        case IPC_MASTER_WORKER_HELLO1_ACK: {
                                               payload_fixed_size = AES_NONCE_BYTES + KEM_CIPHERTEXT_BYTES;
                                               break;
                                           }
        case IPC_MASTER_WORKER_HELLO2_ACK: {
                                               payload_fixed_size = sizeof(uint8_t) + sizeof(uint8_t) + AES_TAG_BYTES;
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
        IPC_VERSION_BYTES +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        payload_fixed_size;
}

static inline size_t_status_t calculate_ipc_payload_size(const char *label, const ipc_protocol_t* p) {
    size_t_status_t result;
    result.r_size_t = 0;
    result.status = FAILURE;
    size_t payload_fixed_size = calculate_ipc_payload_fixed_size(label, p->type, true);
    if (payload_fixed_size == 0) {
        LOG_ERROR("%sInvalid Ipc Payload Size.", label);
        result.status = FAILURE;
        return result;
    }
    size_t payload_dynamic_size = 0;
    switch (p->type) {
        case IPC_UDP_DATA: {
                               if (!p->payload.ipc_udp_data) {
                                   LOG_ERROR("%sIPC_UDP_DATA payload is NULL.", label);
                                   result.status = FAILURE;
                                   return result;
                               }
                               payload_dynamic_size = p->payload.ipc_udp_data->len;
                               break;
                           }
        case IPC_WORKER_WORKER_DATA: {
                               if (!p->payload.ipc_worker_worker_data) {
                                   LOG_ERROR("%sIPC_WORKER_WORKER_DATA payload is NULL.", label);
                                   result.status = FAILURE;
                                   return result;
                               }
                               payload_dynamic_size = p->payload.ipc_worker_worker_data->len;
                               break;
                           }
        case IPC_MASTER_LOGIC_LISTAB: {
                                          if (!p->payload.ipc_master_logic_listab) {
                                              LOG_ERROR("%sIPC_MASTER_LOGIC_LISTAB payload is NULL.", label);
                                              result.status = FAILURE;
                                              return result;
                                          }
                                          payload_dynamic_size = ipc_master_logic_listab_samples_size(p->payload.ipc_master_logic_listab);
                                          break;
                                      }
        default:
                           payload_dynamic_size = 0;
    }
    result.r_size_t = payload_fixed_size + payload_dynamic_size;
    result.status = SUCCESS;
    return result;
}

static inline ssize_t_status_t ipc_serialize(const char *label, oritlsf_pool_t *pool, uint8_t* key_aes, uint8_t* key_mac, uint8_t* nonce, uint32_t *ctr, const ipc_protocol_t *p, uint8_t **ptr_buffer, size_t buffer_size) {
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
    if (CHECK_BUFFER_BOUNDS(offset, IPC_VERSION_BYTES, buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    memcpy(current_buffer + offset, p->version, IPC_VERSION_BYTES);
    offset += IPC_VERSION_BYTES;
    if (CHECK_BUFFER_BOUNDS(offset, sizeof(uint8_t), buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    memcpy(current_buffer + offset, (uint8_t *)&p->type, sizeof(uint8_t));
    offset += sizeof(uint8_t);
    if (CHECK_BUFFER_BOUNDS(offset, sizeof(uint8_t), buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    memcpy(current_buffer + offset, (uint8_t *)&p->wot, sizeof(uint8_t));
    offset += sizeof(uint8_t);
    if (CHECK_BUFFER_BOUNDS(offset, sizeof(uint8_t), buffer_size) != SUCCESS) {
        result.status = FAILURE_OOBUF;
        return result;
    }
    memcpy(current_buffer + offset, &p->index, sizeof(uint8_t));
    offset += sizeof(uint8_t);
    status_t result_pyld = FAILURE;
    switch (p->type) {
        case IPC_MASTER_WORKER_INFO:
            result_pyld = ipc_serialize_master_worker_info(label, p->payload.ipc_master_worker_info, current_buffer, buffer_size, &offset);
            break;
        case IPC_WORKER_MASTER_INFO:
            result_pyld = ipc_serialize_worker_master_info(label, p->payload.ipc_worker_master_info, current_buffer, buffer_size, &offset);
            break;
        case IPC_WORKER_MASTER_DISCONNECT:
            result_pyld = ipc_serialize_worker_master_disconnect(label, p->payload.ipc_worker_master_disconnect, current_buffer, buffer_size, &offset);
            break;
        case IPC_WORKER_MASTER_INFO_JABATAN:
            result_pyld = ipc_serialize_worker_master_info_jabatan(label, p->payload.ipc_worker_master_info_jabatan, current_buffer, buffer_size, &offset);
            break;
        case IPC_WORKER_WORKER_INFO:
            result_pyld = ipc_serialize_worker_worker_info(label, p->payload.ipc_worker_worker_info, current_buffer, buffer_size, &offset);
            break;
        case IPC_WORKER_WORKER_INFO_JABATAN:
            result_pyld = ipc_serialize_worker_worker_info_jabatan(label, p->payload.ipc_worker_worker_info_jabatan, current_buffer, buffer_size, &offset);
            break;
        case IPC_JABATAN_JOBDESK:
            result_pyld = ipc_serialize_jabatan_jobdesk(label, p->payload.ipc_jabatan_jobdesk, current_buffer, buffer_size, &offset);
            break;
        case IPC_LOGIC_LOGIC_TIMESYNC:
            result_pyld = ipc_serialize_logic_logic_timesync(label, p->payload.ipc_logic_logic_timesync, current_buffer, buffer_size, &offset);
            break;
        case IPC_LOGIC_LOGIC_LISTAB:
            result_pyld = ipc_serialize_logic_logic_listab(label, p->payload.ipc_logic_logic_listab, current_buffer, buffer_size, &offset);
            break;
        case IPC_LOGIC_MASTER_LISTAB:
            result_pyld = ipc_serialize_logic_master_listab(label, p->payload.ipc_logic_master_listab, current_buffer, buffer_size, &offset);
            break;
        case IPC_LOGIC_MASTER_TIMESYNC:
            result_pyld = ipc_serialize_logic_master_timesync(label, p->payload.ipc_logic_master_timesync, current_buffer, buffer_size, &offset);
            break;
        case IPC_LOGIC_COW_SESSION:
            result_pyld = ipc_serialize_logic_cow_connect(label, p->payload.ipc_logic_cow_connect, current_buffer, buffer_size, &offset);
            break;
        case IPC_MASTER_LOGIC_IDCONN:
            result_pyld = ipc_serialize_master_logic_idconn(label, p->payload.ipc_master_logic_idconn, current_buffer, buffer_size, &offset);
            break;
        case IPC_MASTER_LOGIC_TIMESYNC:
            result_pyld = ipc_serialize_master_logic_timesync(label, p->payload.ipc_master_logic_timesync, current_buffer, buffer_size, &offset);
            break;
        case IPC_MASTER_LOGIC_LISTAB:
            result_pyld = ipc_serialize_master_logic_listab(label, p->payload.ipc_master_logic_listab, current_buffer, buffer_size, &offset);
            break;
        case IPC_MASTER_WORKER_INFO_JABATAN:
            result_pyld = ipc_serialize_master_worker_info_jabatan(label, p->payload.ipc_master_worker_info_jabatan, current_buffer, buffer_size, &offset);
            break;
        case IPC_WORKER_WORKER_DATA:
            result_pyld = ipc_serialize_worker_worker_data(label, p->payload.ipc_worker_worker_data, current_buffer, buffer_size, &offset);
            break;
        case IPC_WORKER_MASTER_HEARTBEAT:
            result_pyld = ipc_serialize_worker_master_heartbeat(label, p->payload.ipc_worker_master_heartbeat, current_buffer, buffer_size, &offset);
            break;
        case IPC_UDP_DATA:
            result_pyld = ipc_serialize_udp_data(label, p->payload.ipc_udp_data, current_buffer, buffer_size, &offset);
            break;
        case IPC_UDP_DATA_ACK:
            result_pyld = ipc_serialize_udp_data_ack(label, p->payload.ipc_udp_data_ack, current_buffer, buffer_size, &offset);
            break;
        case IPC_WORKER_MASTER_HELLO1:
            result_pyld = ipc_serialize_worker_master_hello1(label, p->payload.ipc_worker_master_hello1, current_buffer, buffer_size, &offset);
            break;
        case IPC_WORKER_MASTER_HELLO2:
            result_pyld = ipc_serialize_worker_master_hello2(label, p->payload.ipc_worker_master_hello2, current_buffer, buffer_size, &offset);
            break;
        case IPC_MASTER_WORKER_HELLO1_ACK:
            result_pyld = ipc_serialize_master_worker_hello1_ack(label, p->payload.ipc_master_worker_hello1_ack, current_buffer, buffer_size, &offset);
            break;
        case IPC_MASTER_WORKER_HELLO2_ACK:
            result_pyld = ipc_serialize_master_worker_hello2_ack(label, p->payload.ipc_master_worker_hello2_ack, current_buffer, buffer_size, &offset);
            break;

        default:
            LOG_ERROR("%sUnknown protocol type for serialization: 0x%02x", label, p->type);
            result.status = FAILURE_IPYLD;
            return result;
    }
    if (result_pyld != SUCCESS) {
        LOG_ERROR("%sPayload serialization failed with status %d.", label, result_pyld);
        result.status = FAILURE_IPYLD;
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
            IPC_VERSION_BYTES +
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
        if (pctr == *(uint32_t *)ctr) {
            increment_ctr(ctr, nonce);
        }
    }
    result.r_ssize_t = (ssize_t)offset;
    result.status = SUCCESS;
    return result;
}

#endif
