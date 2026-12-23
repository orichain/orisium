#ifndef IPC_WORKER_MASTER_DISCONNECT_H
#define IPC_WORKER_MASTER_DISCONNECT_H

#include "ipc/protocol.h"
#include "log.h"
#include "utilities.h"

enum {
    IPC_WORKER_MASTER_DISCONNECT_SIZE = sizeof(uint8_t) + sizeof(uint64_t) + DOUBLE_ARRAY_SIZE
};

static inline status_t ipc_serialize_worker_master_disconnect(const char *label, const ipc_worker_master_disconnect_t *payload, uint8_t *buffer, size_t buffer_size, size_t *offset) {
    if (!payload || !buffer || !offset) {
        LOG_ERROR("%sInvalid input pointers.", label);
        return FAILURE;
    }
    if (*offset > buffer_size || IPC_WORKER_MASTER_DISCONNECT_SIZE > buffer_size - *offset) {
        return FAILURE_OOBUF;
    }

    uint8_t *cursor = buffer + *offset;
    *cursor++ = payload->session_index;
    const uint64_t try_count_be = htobe64(payload->try_count);
    memcpy(cursor, &try_count_be, sizeof(try_count_be));
    cursor += sizeof(try_count_be);
    double_to_uint8_be(payload->rtt, cursor);
    *offset += IPC_WORKER_MASTER_DISCONNECT_SIZE;
    return SUCCESS;
}

static inline status_t ipc_deserialize_worker_master_disconnect(const char *label, ipc_protocol_t *p, const uint8_t *buffer, size_t total_buffer_len, size_t *offset_ptr) {
    if (!p || !buffer || !offset_ptr || !p->payload.ipc_worker_master_disconnect) {
        LOG_ERROR("%sInvalid input pointers.", label);
        return FAILURE;
    }
    size_t current_offset = *offset_ptr;
    const uint8_t *cursor = buffer + current_offset;
    if (current_offset + IPC_WORKER_MASTER_DISCONNECT_SIZE > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading IPC_WORKER_MASTER_DISCONNECT.", label);
        return FAILURE_OOBUF;
    }
    ipc_worker_master_disconnect_t *payload = p->payload.ipc_worker_master_disconnect;
    payload->session_index = *cursor++;
    uint64_t try_count_be;
    memcpy(&try_count_be, cursor, sizeof(try_count_be));
    payload->try_count = be64toh(try_count_be);
    cursor += sizeof(try_count_be);
    payload->rtt = uint8_be_to_double(cursor);
    current_offset += IPC_WORKER_MASTER_DISCONNECT_SIZE;
    *offset_ptr = current_offset;
    return SUCCESS;
}

static inline ipc_protocol_t_status_t ipc_prepare_cmd_worker_master_disconnect(const char *label, oritlsf_pool_t *pool, worker_type_t wot, uint8_t index, uint8_t session_index, uint64_t try_count, double rtt) {
    ipc_protocol_t_status_t result;
    result.r_ipc_protocol_t = (ipc_protocol_t *)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_protocol_t));
    result.status = FAILURE;
    if (!result.r_ipc_protocol_t) {
        LOG_ERROR("%sFailed to allocate ipc_protocol_t. %s", label, strerror(errno));
        return result;
    }
    result.r_ipc_protocol_t->version[0] = IPC_VERSION_MAJOR;
    result.r_ipc_protocol_t->version[1] = IPC_VERSION_MINOR;
    result.r_ipc_protocol_t->wot = wot;
    result.r_ipc_protocol_t->index = index;
    result.r_ipc_protocol_t->type = IPC_WORKER_MASTER_DISCONNECT;
    ipc_worker_master_disconnect_t *payload = (ipc_worker_master_disconnect_t *)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_worker_master_disconnect_t));
    if (!payload) {
        LOG_ERROR("%sFailed to allocate ipc_worker_master_disconnect_t payload. %s", label, strerror(errno));
        CLOSE_IPC_PROTOCOL(pool, &result.r_ipc_protocol_t);
        return result;
    }
    payload->session_index = session_index;
    payload->try_count = try_count;
    payload->rtt = rtt;
    result.r_ipc_protocol_t->payload.ipc_worker_master_disconnect = payload;
    result.status = SUCCESS;
    return result;
}

#endif
