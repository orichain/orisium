#ifndef IPC_DESERIALIZE_H
#define IPC_DESERIALIZE_H

#include "ipc/serialize.h"

static inline ipc_protocol_t_status_t ipc_deserialize(const char *label, oritlsf_pool_t *pool, uint8_t* key_aes, uint8_t* nonce, uint32_t *ctr, uint8_t* buffer, size_t len) {
    ipc_protocol_t_status_t result;
    result.r_ipc_protocol_t = NULL;
    result.status = FAILURE;
    const size_t data_offset = AES_TAG_BYTES +
        sizeof(uint32_t) +
        IPC_VERSION_BYTES +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t);
    if (!buffer || len < data_offset) {
        LOG_ERROR("%sBuffer terlalu kecil untuk Version dan Type. Len: %zu", label, len);
        result.status = FAILURE_OOBUF;
        return result;
    }
    ipc_protocol_t* p = (ipc_protocol_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_protocol_t));
    if (!p) {
        LOG_ERROR("%sFailed to allocate ipc_protocol_t. %s", label, strerror(errno));
        result.status = FAILURE_NOMEM;
        return result;
    }
    LOG_DEBUG("%sAllocating ipc_protocol_t struct: %zu bytes.", label, sizeof(ipc_protocol_t));
    size_t current_buffer_offset = 0;
    memcpy(p->mac, buffer + current_buffer_offset, AES_TAG_BYTES);
    current_buffer_offset += AES_TAG_BYTES;
    uint32_t data_ctr_be;
    memcpy(&data_ctr_be, buffer + current_buffer_offset, sizeof(uint32_t));
    p->ctr = be32toh(data_ctr_be);
    current_buffer_offset += sizeof(uint32_t);
    memcpy(p->version, buffer + current_buffer_offset, IPC_VERSION_BYTES);
    current_buffer_offset += IPC_VERSION_BYTES;
    memcpy((uint8_t *)&p->type, buffer + current_buffer_offset, sizeof(uint8_t));
    current_buffer_offset += sizeof(uint8_t);
    memcpy((uint8_t *)&p->wot, buffer + current_buffer_offset, sizeof(uint8_t));
    current_buffer_offset += sizeof(uint8_t);
    memcpy(&p->index, buffer + current_buffer_offset, sizeof(uint8_t));
    current_buffer_offset += sizeof(uint8_t);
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
            CLOSE_IPC_PROTOCOL(pool, &p);
            result.status = FAILURE;
            return result;
        }
    }
    //----------------------------------------------------------------------
    size_t fixed_payload_size = calculate_ipc_payload_fixed_size(label, p->type, false);
    LOG_DEBUG("%sDeserializing type 0x%02x. Current offset: %zu", label, p->type, current_buffer_offset);
    status_t result_pyld = FAILURE;
    switch (p->type) {
        case IPC_MASTER_WORKER_INFO: {
                                         if (current_buffer_offset + fixed_payload_size > len) {
                                             LOG_ERROR("%sBuffer terlalu kecil untuk IPC_MASTER_WORKER_INFO fixed header.", label);
                                             CLOSE_IPC_PROTOCOL(pool, &p);
                                             result.status = FAILURE_OOBUF;
                                             return result;
                                         }
                                         ipc_master_worker_info_t *payload = (ipc_master_worker_info_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_master_worker_info_t));
                                         if (!payload) {
                                             LOG_ERROR("%sFailed to allocate ipc_master_worker_info_t without FAM. %s", label, strerror(errno));
                                             CLOSE_IPC_PROTOCOL(pool, &p);
                                             result.status = FAILURE_NOMEM;
                                             return result;
                                         }
                                         p->payload.ipc_master_worker_info = payload;
                                         result_pyld = ipc_deserialize_master_worker_info(label, p, buffer, len, &current_buffer_offset);
                                         break;
                                     }
        case IPC_WORKER_MASTER_INFO: {
                                         if (current_buffer_offset + fixed_payload_size > len) {
                                             LOG_ERROR("%sBuffer terlalu kecil untuk IPC_WORKER_MASTER_INFO fixed header.", label);
                                             CLOSE_IPC_PROTOCOL(pool, &p);
                                             result.status = FAILURE_OOBUF;
                                             return result;
                                         }
                                         ipc_worker_master_info_t *payload = (ipc_worker_master_info_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_worker_master_info_t));
                                         if (!payload) {
                                             LOG_ERROR("%sFailed to allocate ipc_worker_master_info_t without FAM. %s", label, strerror(errno));
                                             CLOSE_IPC_PROTOCOL(pool, &p);
                                             result.status = FAILURE_NOMEM;
                                             return result;
                                         }
                                         p->payload.ipc_worker_master_info = payload;
                                         result_pyld = ipc_deserialize_worker_master_info(label, p, buffer, len, &current_buffer_offset);
                                         break;
                                     }
        case IPC_WORKER_MASTER_INFO_JABATAN: {
                                         if (current_buffer_offset + fixed_payload_size > len) {
                                             LOG_ERROR("%sBuffer terlalu kecil untuk IPC_WORKER_MASTER_INFO_JABATAN fixed header.", label);
                                             CLOSE_IPC_PROTOCOL(pool, &p);
                                             result.status = FAILURE_OOBUF;
                                             return result;
                                         }
                                         ipc_worker_master_info_jabatan_t *payload = (ipc_worker_master_info_jabatan_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_worker_master_info_jabatan_t));
                                         if (!payload) {
                                             LOG_ERROR("%sFailed to allocate ipc_worker_master_info_jabatan_t without FAM. %s", label, strerror(errno));
                                             CLOSE_IPC_PROTOCOL(pool, &p);
                                             result.status = FAILURE_NOMEM;
                                             return result;
                                         }
                                         p->payload.ipc_worker_master_info_jabatan = payload;
                                         result_pyld = ipc_deserialize_worker_master_info_jabatan(label, p, buffer, len, &current_buffer_offset);
                                         break;
                                     }
        case IPC_WORKER_WORKER_INFO: {
                                         if (current_buffer_offset + fixed_payload_size > len) {
                                             LOG_ERROR("%sBuffer terlalu kecil untuk IPC_WORKER_WORKER_INFO fixed header.", label);
                                             CLOSE_IPC_PROTOCOL(pool, &p);
                                             result.status = FAILURE_OOBUF;
                                             return result;
                                         }
                                         ipc_worker_worker_info_t *payload = (ipc_worker_worker_info_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_worker_worker_info_t));
                                         if (!payload) {
                                             LOG_ERROR("%sFailed to allocate ipc_worker_worker_info_t without FAM. %s", label, strerror(errno));
                                             CLOSE_IPC_PROTOCOL(pool, &p);
                                             result.status = FAILURE_NOMEM;
                                             return result;
                                         }
                                         p->payload.ipc_worker_worker_info = payload;
                                         result_pyld = ipc_deserialize_worker_worker_info(label, p, buffer, len, &current_buffer_offset);
                                         break;
                                     }
        case IPC_WORKER_WORKER_DATA: {
                                       if (current_buffer_offset + fixed_payload_size > len) {
                                           LOG_ERROR("%sBuffer terlalu kecil untuk IPC_WORKER_WORKER_DATA fixed header.", label);
                                           CLOSE_IPC_PROTOCOL(pool, &p);
                                           result.status = FAILURE_OOBUF;
                                           return result;
                                       }
                                       size_t fixed_header_blen_size = fixed_payload_size - sizeof(uint16_t);
                                       uint16_t actual_data_len_be;
                                       memcpy(&actual_data_len_be, buffer + current_buffer_offset + fixed_header_blen_size, sizeof(uint16_t));
                                       uint16_t actual_data_len = be16toh(actual_data_len_be);
                                       ipc_worker_worker_data_t *payload = (ipc_worker_worker_data_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_worker_worker_data_t) + actual_data_len);
                                       if (!payload) {
                                           LOG_ERROR("%sFailed to allocate ipc_worker_worker_data_t with FAM. %s", label, strerror(errno));
                                           CLOSE_IPC_PROTOCOL(pool, &p);
                                           result.status = FAILURE_NOMEM;
                                           return result;
                                       }
                                       p->payload.ipc_worker_worker_data = payload;
                                       result_pyld = ipc_deserialize_worker_worker_data(label, p, buffer, len, &current_buffer_offset);
                                       break;
                                  }
        case IPC_WORKER_WORKER_INFO_JABATAN: {
                                       if (current_buffer_offset + fixed_payload_size > len) {
                                           LOG_ERROR("%sBuffer terlalu kecil untuk IPC_WORKER_WORKER_INFO_JABATAN fixed header.", label);
                                           CLOSE_IPC_PROTOCOL(pool, &p);
                                           result.status = FAILURE_OOBUF;
                                           return result;
                                       }
                                       ipc_worker_worker_info_jabatan_t *payload = (ipc_worker_worker_info_jabatan_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_worker_worker_info_jabatan_t));
                                       if (!payload) {
                                           LOG_ERROR("%sFailed to allocate ipc_worker_worker_info_jabatan_t without FAM. %s", label, strerror(errno));
                                           CLOSE_IPC_PROTOCOL(pool, &p);
                                           result.status = FAILURE_NOMEM;
                                           return result;
                                       }
                                       p->payload.ipc_worker_worker_info_jabatan = payload;
                                       result_pyld = ipc_deserialize_worker_worker_info_jabatan(label, p, buffer, len, &current_buffer_offset);
                                       break;
                                  }
        case IPC_JABATAN_JOBDESK: {
                                       if (current_buffer_offset + fixed_payload_size > len) {
                                           LOG_ERROR("%sBuffer terlalu kecil untuk IPC_JABATAN_JOBDESK fixed header.", label);
                                           CLOSE_IPC_PROTOCOL(pool, &p);
                                           result.status = FAILURE_OOBUF;
                                           return result;
                                       }
                                       ipc_jabatan_jobdesk_t *payload = (ipc_jabatan_jobdesk_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_jabatan_jobdesk_t));
                                       if (!payload) {
                                           LOG_ERROR("%sFailed to allocate ipc_jabatan_jobdesk_t without FAM. %s", label, strerror(errno));
                                           CLOSE_IPC_PROTOCOL(pool, &p);
                                           result.status = FAILURE_NOMEM;
                                           return result;
                                       }
                                       p->payload.ipc_jabatan_jobdesk = payload;
                                       result_pyld = ipc_deserialize_jabatan_jobdesk(label, p, buffer, len, &current_buffer_offset);
                                       break;
                                  }
        case IPC_LOGIC_LOGIC_TIMESYNC: {
                                       if (current_buffer_offset + fixed_payload_size > len) {
                                           LOG_ERROR("%sBuffer terlalu kecil untuk IPC_LOGIC_LOGIC_TIMESYNC fixed header.", label);
                                           CLOSE_IPC_PROTOCOL(pool, &p);
                                           result.status = FAILURE_OOBUF;
                                           return result;
                                       }
                                       ipc_logic_logic_timesync_t *payload = (ipc_logic_logic_timesync_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_logic_logic_timesync_t));
                                       if (!payload) {
                                           LOG_ERROR("%sFailed to allocate ipc_logic_logic_timesync_t without FAM. %s", label, strerror(errno));
                                           CLOSE_IPC_PROTOCOL(pool, &p);
                                           result.status = FAILURE_NOMEM;
                                           return result;
                                       }
                                           p->payload.ipc_logic_logic_timesync = payload;
                                           result_pyld = ipc_deserialize_logic_logic_timesync(label, p, buffer, len, &current_buffer_offset);
                                           break;
                                   }
        case IPC_LOGIC_LOGIC_LISTAB: {
                                        if (len - current_buffer_offset != fixed_payload_size) {
                                            LOG_ERROR("%sUkuran payload IPC_LOGIC_LOGIC_LISTAB tidak valid.", label);
                                            CLOSE_IPC_PROTOCOL(pool, &p);
                                            result.status = FAILURE_IPYLD;
                                            return result;
                                        }
                                        ipc_logic_logic_listab_t *payload = (ipc_logic_logic_listab_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_logic_logic_listab_t));
                                        if (!payload) {
                                            LOG_ERROR("%sFailed to allocate ipc_logic_logic_listab_t without FAM. %s", label, strerror(errno));
                                            CLOSE_IPC_PROTOCOL(pool, &p);
                                            result.status = FAILURE_NOMEM;
                                            return result;
                                        }
                                        p->payload.ipc_logic_logic_listab = payload;
                                        result_pyld = ipc_deserialize_logic_logic_listab(label, p, buffer, len, &current_buffer_offset);
                                        break;
                                    }
        case IPC_LOGIC_MASTER_LISTAB: {
                                          if (len - current_buffer_offset != fixed_payload_size) {
                                              LOG_ERROR("%sUkuran payload IPC_LOGIC_MASTER_LISTAB tidak valid.", label);
                                              CLOSE_IPC_PROTOCOL(pool, &p);
                                              result.status = FAILURE_IPYLD;
                                              return result;
                                          }
                                          ipc_logic_master_listab_t *payload = (ipc_logic_master_listab_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_logic_master_listab_t));
                                          if (!payload) {
                                              LOG_ERROR("%sFailed to allocate ipc_logic_master_listab_t without FAM. %s", label, strerror(errno));
                                              CLOSE_IPC_PROTOCOL(pool, &p);
                                              result.status = FAILURE_NOMEM;
                                              return result;
                                          }
                                          p->payload.ipc_logic_master_listab = payload;
                                          result_pyld = ipc_deserialize_logic_master_listab(label, p, buffer, len, &current_buffer_offset);
                                          break;
                                      }
        case IPC_LOGIC_MASTER_TIMESYNC: {
                                           if (len - current_buffer_offset != fixed_payload_size) {
                                               LOG_ERROR("%sUkuran payload IPC_LOGIC_MASTER_TIMESYNC tidak valid.", label);
                                               CLOSE_IPC_PROTOCOL(pool, &p);
                                               result.status = FAILURE_IPYLD;
                                               return result;
                                           }
                                           ipc_logic_master_timesync_t *payload = (ipc_logic_master_timesync_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_logic_master_timesync_t));
                                           if (!payload) {
                                               LOG_ERROR("%sFailed to allocate ipc_logic_master_timesync_t without FAM. %s", label, strerror(errno));
                                               CLOSE_IPC_PROTOCOL(pool, &p);
                                               result.status = FAILURE_NOMEM;
                                               return result;
                                           }
                                           p->payload.ipc_logic_master_timesync = payload;
                                           result_pyld = ipc_deserialize_logic_master_timesync(label, p, buffer, len, &current_buffer_offset);
                                           break;
                                       }
        case IPC_LOGIC_COW_SESSION: {
                                         if (len - current_buffer_offset != fixed_payload_size) {
                                             LOG_ERROR("%sUkuran payload IPC_LOGIC_COW_SESSION tidak valid.", label);
                                             CLOSE_IPC_PROTOCOL(pool, &p);
                                             result.status = FAILURE_IPYLD;
                                             return result;
                                         }
                                         ipc_logic_cow_session_t *payload = (ipc_logic_cow_session_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_logic_cow_session_t));
                                         if (!payload) {
                                             LOG_ERROR("%sFailed to allocate ipc_logic_cow_session_t without FAM. %s", label, strerror(errno));
                                             CLOSE_IPC_PROTOCOL(pool, &p);
                                             result.status = FAILURE_NOMEM;
                                             return result;
                                         }
                                         p->payload.ipc_logic_cow_session = payload;
                                         result_pyld = ipc_deserialize_logic_cow_connect(label, p, buffer, len, &current_buffer_offset);
                                         break;
                                     }
        case IPC_MASTER_LOGIC_IDCONN: {
                                          if (len - current_buffer_offset != fixed_payload_size) {
                                              LOG_ERROR("%sUkuran payload IPC_MASTER_LOGIC_IDCONN tidak valid.", label);
                                              CLOSE_IPC_PROTOCOL(pool, &p);
                                              result.status = FAILURE_IPYLD;
                                              return result;
                                          }
                                          ipc_master_logic_idconn_t *payload = (ipc_master_logic_idconn_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_master_logic_idconn_t));
                                          if (!payload) {
                                              LOG_ERROR("%sFailed to allocate ipc_master_logic_idconn_t without FAM. %s", label, strerror(errno));
                                              CLOSE_IPC_PROTOCOL(pool, &p);
                                              result.status = FAILURE_NOMEM;
                                              return result;
                                          }
                                          p->payload.ipc_master_logic_idconn = payload;
                                          result_pyld = ipc_deserialize_master_logic_idconn(label, p, buffer, len, &current_buffer_offset);
                                          break;
                                      }
        case IPC_MASTER_LOGIC_TIMESYNC: {
                                           if (len - current_buffer_offset != fixed_payload_size) {
                                               LOG_ERROR("%sUkuran payload IPC_MASTER_LOGIC_TIMESYNC tidak valid.", label);
                                               CLOSE_IPC_PROTOCOL(pool, &p);
                                               result.status = FAILURE_IPYLD;
                                               return result;
                                           }
                                           ipc_master_logic_timesync_t *payload = (ipc_master_logic_timesync_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_master_logic_timesync_t));
                                           if (!payload) {
                                               LOG_ERROR("%sFailed to allocate ipc_master_logic_timesync_t without FAM. %s", label, strerror(errno));
                                               CLOSE_IPC_PROTOCOL(pool, &p);
                                               result.status = FAILURE_NOMEM;
                                               return result;
                                           }
                                           p->payload.ipc_master_logic_timesync = payload;
                                           result_pyld = ipc_deserialize_master_logic_timesync(label, p, buffer, len, &current_buffer_offset);
                                           break;
                                       }
        case IPC_MASTER_LOGIC_LISTAB: {
                                          if (current_buffer_offset + fixed_payload_size > len) {
                                              LOG_ERROR("%sBuffer terlalu kecil untuk IPC_MASTER_LOGIC_LISTAB fixed header.", label);
                                              CLOSE_IPC_PROTOCOL(pool, &p);
                                              result.status = FAILURE_OOBUF;
                                              return result;
                                          }
                                          const size_t lengths_offset = fixed_payload_size - 2 * sizeof(uint16_t);
                                          uint16_t retry_len_be;
                                          uint16_t rtt_len_be;
                                          memcpy(&retry_len_be, buffer + current_buffer_offset + lengths_offset, sizeof(retry_len_be));
                                          memcpy(&rtt_len_be, buffer + current_buffer_offset + lengths_offset + sizeof(uint16_t), sizeof(rtt_len_be));
                                          const size_t samples_size = ((size_t)be16toh(retry_len_be) + (size_t)be16toh(rtt_len_be)) * sizeof(double);
                                          if (len - current_buffer_offset != fixed_payload_size + samples_size) {
                                              LOG_ERROR("%sUkuran payload IPC_MASTER_LOGIC_LISTAB tidak valid.", label);
                                              CLOSE_IPC_PROTOCOL(pool, &p);
                                              result.status = FAILURE_IPYLD;
                                              return result;
                                          }
                                          ipc_master_logic_listab_t *payload = (ipc_master_logic_listab_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_master_logic_listab_t) + samples_size);
                                          if (!payload) {
                                              LOG_ERROR("%sFailed to allocate ipc_master_logic_listab_t with FAM. %s", label, strerror(errno));
                                              CLOSE_IPC_PROTOCOL(pool, &p);
                                              result.status = FAILURE_NOMEM;
                                              return result;
                                          }
                                          p->payload.ipc_master_logic_listab = payload;
                                          result_pyld = ipc_deserialize_master_logic_listab(label, p, buffer, len, &current_buffer_offset);
                                          break;
                                      }
        case IPC_MASTER_WORKER_INFO_JABATAN: {
                                                if (len - current_buffer_offset != fixed_payload_size) {
                                                    LOG_ERROR("%sUkuran payload IPC_MASTER_WORKER_INFO_JABATAN tidak valid.", label);
                                                    CLOSE_IPC_PROTOCOL(pool, &p);
                                                    result.status = FAILURE_IPYLD;
                                                    return result;
                                                }
                                                ipc_master_worker_info_jabatan_t *payload = (ipc_master_worker_info_jabatan_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_master_worker_info_jabatan_t));
                                                if (!payload) {
                                                    LOG_ERROR("%sFailed to allocate ipc_master_worker_info_jabatan_t without FAM. %s", label, strerror(errno));
                                                    CLOSE_IPC_PROTOCOL(pool, &p);
                                                    result.status = FAILURE_NOMEM;
                                                    return result;
                                                }
                                                p->payload.ipc_master_worker_info_jabatan = payload;
                                                result_pyld = ipc_deserialize_master_worker_info_jabatan(label, p, buffer, len, &current_buffer_offset);
                                                break;
                                            }
        case IPC_WORKER_MASTER_DISCONNECT: {
                                              if (len - current_buffer_offset != fixed_payload_size) {
                                                  LOG_ERROR("%sUkuran payload IPC_WORKER_MASTER_DISCONNECT tidak valid.", label);
                                                  CLOSE_IPC_PROTOCOL(pool, &p);
                                                  result.status = FAILURE_IPYLD;
                                                  return result;
                                              }
                                              ipc_worker_master_disconnect_t *payload = (ipc_worker_master_disconnect_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_worker_master_disconnect_t));
                                              if (!payload) {
                                                  LOG_ERROR("%sFailed to allocate ipc_worker_master_disconnect_t without FAM. %s", label, strerror(errno));
                                                  CLOSE_IPC_PROTOCOL(pool, &p);
                                                  result.status = FAILURE_NOMEM;
                                                  return result;
                                              }
                                              p->payload.ipc_worker_master_disconnect = payload;
                                              result_pyld = ipc_deserialize_worker_master_disconnect(label, p, buffer, len, &current_buffer_offset);
                                              break;
                                          }
        case IPC_WORKER_MASTER_HEARTBEAT: {
                                              if (current_buffer_offset + fixed_payload_size > len) {
                                                  LOG_ERROR("%sBuffer terlalu kecil untuk IPC_WORKER_MASTER_HEARTBEAT fixed header.", label);
                                                  CLOSE_IPC_PROTOCOL(pool, &p);
                                                  result.status = FAILURE_OOBUF;
                                                  return result;
                                              }
                                              ipc_worker_master_heartbeat_t *payload = (ipc_worker_master_heartbeat_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_worker_master_heartbeat_t));
                                              if (!payload) {
                                                  LOG_ERROR("%sFailed to allocate ipc_worker_master_heartbeat_t without FAM. %s", label, strerror(errno));
                                                  CLOSE_IPC_PROTOCOL(pool, &p);
                                                  result.status = FAILURE_NOMEM;
                                                  return result;
                                              }
                                              p->payload.ipc_worker_master_heartbeat = payload;
                                              result_pyld = ipc_deserialize_worker_master_heartbeat(label, p, buffer, len, &current_buffer_offset);
                                              break;
                                          }
        case IPC_UDP_DATA: {
                               if (current_buffer_offset + fixed_payload_size > len) {
                                   LOG_ERROR("%sBuffer terlalu kecil untuk IPC_UDP_DATA fixed header.", label);
                                   CLOSE_IPC_PROTOCOL(pool, &p);
                                   result.status = FAILURE_OOBUF;
                                   return result;
                               }
                               size_t fixed_header_blen_size = fixed_payload_size - sizeof(uint16_t);
                               uint16_t actual_data_len_be;
                               memcpy(&actual_data_len_be, buffer + current_buffer_offset + fixed_header_blen_size, sizeof(uint16_t));
                               uint16_t actual_data_len = be16toh(actual_data_len_be);
                               ipc_udp_data_t *payload = (ipc_udp_data_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_udp_data_t) + actual_data_len);
                               if (!payload) {
                                   LOG_ERROR("%sFailed to allocate ipc_udp_data_t with FAM. %s", label, strerror(errno));
                                   CLOSE_IPC_PROTOCOL(pool, &p);
                                   result.status = FAILURE_NOMEM;
                                   return result;
                               }
                               p->payload.ipc_udp_data = payload;
                               result_pyld = ipc_deserialize_udp_data(label, p, buffer, len, &current_buffer_offset);
                               break;
                           }
        case IPC_UDP_DATA_ACK: {
                                   if (current_buffer_offset + fixed_payload_size > len) {
                                       LOG_ERROR("%sBuffer terlalu kecil untuk IPC_UDP_DATA_ACK fixed header.", label);
                                       CLOSE_IPC_PROTOCOL(pool, &p);
                                       result.status = FAILURE_OOBUF;
                                       return result;
                                   }
                                   ipc_udp_data_ack_t *payload = (ipc_udp_data_ack_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_udp_data_ack_t));
                                   if (!payload) {
                                       LOG_ERROR("%sFailed to allocate ipc_udp_data_ack_t without FAM. %s", label, strerror(errno));
                                       CLOSE_IPC_PROTOCOL(pool, &p);
                                       result.status = FAILURE_NOMEM;
                                       return result;
                                   }
                                   p->payload.ipc_udp_data_ack = payload;
                                   result_pyld = ipc_deserialize_udp_data_ack(label, p, buffer, len, &current_buffer_offset);
                                   break;
                               }
        case IPC_WORKER_MASTER_HELLO1: {
                                           if (current_buffer_offset + fixed_payload_size > len) {
                                               LOG_ERROR("%sBuffer terlalu kecil untuk IPC_WORKER_MASTER_HELLO1 fixed header.", label);
                                               CLOSE_IPC_PROTOCOL(pool, &p);
                                               result.status = FAILURE_OOBUF;
                                               return result;
                                           }
                                           ipc_worker_master_hello1_t *payload = (ipc_worker_master_hello1_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_worker_master_hello1_t));
                                           if (!payload) {
                                               LOG_ERROR("%sFailed to allocate ipc_worker_master_hello1_t without FAM. %s", label, strerror(errno));
                                               CLOSE_IPC_PROTOCOL(pool, &p);
                                               result.status = FAILURE_NOMEM;
                                               return result;
                                           }
                                           p->payload.ipc_worker_master_hello1 = payload;
                                           result_pyld = ipc_deserialize_worker_master_hello1(label, p, buffer, len, &current_buffer_offset);
                                           break;
                                       }
        case IPC_WORKER_MASTER_HELLO2: {
                                           if (current_buffer_offset + fixed_payload_size > len) {
                                               LOG_ERROR("%sBuffer terlalu kecil untuk IPC_WORKER_MASTER_HELLO1 fixed header.", label);
                                               CLOSE_IPC_PROTOCOL(pool, &p);
                                               result.status = FAILURE_OOBUF;
                                               return result;
                                           }
                                           ipc_worker_master_hello2_t *payload = (ipc_worker_master_hello2_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_worker_master_hello2_t));
                                           if (!payload) {
                                               LOG_ERROR("%sFailed to allocate ipc_worker_master_hello2_t without FAM. %s", label, strerror(errno));
                                               CLOSE_IPC_PROTOCOL(pool, &p);
                                               result.status = FAILURE_NOMEM;
                                               return result;
                                           }
                                           p->payload.ipc_worker_master_hello2 = payload;
                                           result_pyld = ipc_deserialize_worker_master_hello2(label, p, buffer, len, &current_buffer_offset);
                                           break;
                                       }
        case IPC_MASTER_WORKER_HELLO1_ACK: {
                                               if (current_buffer_offset + fixed_payload_size > len) {
                                                   LOG_ERROR("%sBuffer terlalu kecil untuk IPC_MASTER_WORKER_HELLO1_ACK fixed header.", label);
                                                   CLOSE_IPC_PROTOCOL(pool, &p);
                                                   result.status = FAILURE_OOBUF;
                                                   return result;
                                               }
                                               ipc_master_worker_hello1_ack_t *payload = (ipc_master_worker_hello1_ack_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_master_worker_hello1_ack_t));
                                               if (!payload) {
                                                   LOG_ERROR("%sFailed to allocate ipc_master_worker_hello1_ack_t without FAM. %s", label, strerror(errno));
                                                   CLOSE_IPC_PROTOCOL(pool, &p);
                                                   result.status = FAILURE_NOMEM;
                                                   return result;
                                               }
                                               p->payload.ipc_master_worker_hello1_ack = payload;
                                               result_pyld = ipc_deserialize_master_worker_hello1_ack(label, p, buffer, len, &current_buffer_offset);
                                               break;
                                           }
        case IPC_MASTER_WORKER_HELLO2_ACK: {
                                               if (current_buffer_offset + fixed_payload_size > len) {
                                                   LOG_ERROR("%sBuffer terlalu kecil untuk IPC_MASTER_WORKER_HELLO2_ACK fixed header.", label);
                                                   CLOSE_IPC_PROTOCOL(pool, &p);
                                                   result.status = FAILURE_OOBUF;
                                                   return result;
                                               }
                                               ipc_master_worker_hello2_ack_t *payload = (ipc_master_worker_hello2_ack_t*)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_master_worker_hello2_ack_t));
                                               if (!payload) {
                                                   LOG_ERROR("%sFailed to allocate ipc_master_worker_hello2_ack_t without FAM. %s", label, strerror(errno));
                                                   CLOSE_IPC_PROTOCOL(pool, &p);
                                                   result.status = FAILURE_NOMEM;
                                                   return result;
                                               }
                                               p->payload.ipc_master_worker_hello2_ack = payload;
                                               result_pyld = ipc_deserialize_master_worker_hello2_ack(label, p, buffer, len, &current_buffer_offset);
                                               break;
                                           }
        default:
                                           LOG_ERROR("%sUnknown protocol type for deserialization: 0x%02x", label, p->type);
                                           result.status = FAILURE_IPYLD;
                                           CLOSE_IPC_PROTOCOL(pool, &p);
                                           return result;
    }
    if (result_pyld != SUCCESS) {
        LOG_ERROR("%sPayload deserialization failed with status %d.", label, result_pyld);
        CLOSE_IPC_PROTOCOL(pool, &p);
        result.status = FAILURE_IPYLD;
        return result;
    }
    if (current_buffer_offset != len) {
        LOG_ERROR("%sTrailing %zu byte after IPC payload.", label, len - current_buffer_offset);
        CLOSE_IPC_PROTOCOL(pool, &p);
        result.status = FAILURE_IPYLD;
        return result;
    }
    if (memcmp(
                key_aes,
                key0,
                HASHES_BYTES
              ) != 0
       )
    {
        if (p->ctr == *(uint32_t *)ctr) {
            increment_ctr(ctr, nonce);
        }
    }
    result.r_ipc_protocol_t = p;
    result.status = SUCCESS;
    LOG_DEBUG("%sipc_deserialize BERHASIL.", label);
    return result;
}

#endif
