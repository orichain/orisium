#ifndef IPC_MASTER_WORKER_INFO_JABATAN_H
#define IPC_MASTER_WORKER_INFO_JABATAN_H

#include "ipc/protocol.h"
#include "log.h"
#include "types.h"
#include "utilities.h"

enum {
    IPC_MASTER_WORKER_INFO_JABATAN_SIZE = sizeof(uint8_t)
};

static inline status_t ipc_serialize_master_worker_info_jabatan(const char *label, const ipc_master_worker_info_jabatan_t *payload, uint8_t *buffer, size_t buffer_size, size_t *offset) {
    if (!payload || !buffer || !offset) {
        LOG_ERROR("%sInvalid input pointers.", label);
        return FAILURE;
    }
    if (*offset > buffer_size || IPC_MASTER_WORKER_INFO_JABATAN_SIZE > buffer_size - *offset) {
        return FAILURE_OOBUF;
    }
    buffer[*offset] = (uint8_t)payload->jabatan;
    *offset += IPC_MASTER_WORKER_INFO_JABATAN_SIZE;
    return SUCCESS;
}

static inline status_t ipc_deserialize_master_worker_info_jabatan(const char *label, ipc_protocol_t *p, const uint8_t *buffer, size_t total_buffer_len, size_t *offset_ptr) {
    if (!p || !buffer || !offset_ptr || !p->payload.ipc_master_worker_info_jabatan) {
        LOG_ERROR("%sInvalid input pointers.", label);
        return FAILURE;
    }
    size_t current_offset = *offset_ptr;
    if (current_offset + IPC_MASTER_WORKER_INFO_JABATAN_SIZE > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading IPC_MASTER_WORKER_INFO_JABATAN.", label);
        return FAILURE_OOBUF;
    }
    p->payload.ipc_master_worker_info_jabatan->jabatan = (jabatan_t)buffer[current_offset];
    *offset_ptr = current_offset + IPC_MASTER_WORKER_INFO_JABATAN_SIZE;
    return SUCCESS;
}

static inline ipc_protocol_t_status_t ipc_prepare_cmd_master_worker_info_jabatan(const char *label, oritlsf_pool_t *pool, worker_type_t wot, uint8_t index, jabatan_t jabatan) {
    ipc_protocol_t_status_t result = { .status = FAILURE };
    ipc_protocol_t *p = oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(*p));
    if (!p) {
        LOG_ERROR("%sFailed to allocate IPC_MASTER_WORKER_INFO_JABATAN protocol.", label);
        return result;
    }
    p->version[0] = IPC_VERSION_MAJOR;
    p->version[1] = IPC_VERSION_MINOR;
    p->wot = wot;
    p->index = index;
    p->type = IPC_MASTER_WORKER_INFO_JABATAN;
    ipc_master_worker_info_jabatan_t *payload = oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(*payload));
    if (!payload) {
        LOG_ERROR("%sFailed to allocate IPC_MASTER_WORKER_INFO_JABATAN payload.", label);
        CLOSE_IPC_PROTOCOL(pool, &p);
        return result;
    }
    payload->jabatan = jabatan;
    p->payload.ipc_master_worker_info_jabatan = payload;
    result.r_ipc_protocol_t = p;
    result.status = SUCCESS;
    return result;
}

#endif
