#ifndef IPC_LOGIC_MASTER_TIMESYNC_H
#define IPC_LOGIC_MASTER_TIMESYNC_H

#include "ipc/protocol.h"
#include "log.h"
#include "utilities.h"

enum {
    IPC_LOGIC_MASTER_TIMESYNC_SIZE = 2 * sizeof(uint8_t) + sizeof(uint64_t)
};

static inline status_t ipc_serialize_logic_master_timesync(const char *label, const ipc_logic_master_timesync_t *payload, uint8_t *buffer, size_t buffer_size, size_t *offset) {
    if (!payload || !buffer || !offset) {
        LOG_ERROR("%sInvalid input pointers.", label);
        return FAILURE;
    }
    if (*offset > buffer_size || IPC_LOGIC_MASTER_TIMESYNC_SIZE > buffer_size - *offset) {
        return FAILURE_OOBUF;
    }

    uint8_t *cursor = buffer + *offset;
    *cursor++ = payload->session_index;
    *cursor++ = payload->first_start;
    const uint64_t deadline_be = htobe64(payload->next_timesync_deadline);
    memcpy(cursor, &deadline_be, sizeof(deadline_be));
    *offset += IPC_LOGIC_MASTER_TIMESYNC_SIZE;
    return SUCCESS;
}

static inline status_t ipc_deserialize_logic_master_timesync(const char *label, ipc_protocol_t *p, const uint8_t *buffer, size_t total_buffer_len, size_t *offset_ptr) {
    if (!p || !buffer || !offset_ptr || !p->payload.ipc_logic_master_timesync) {
        LOG_ERROR("%sInvalid input pointers.", label);
        return FAILURE;
    }
    size_t current_offset = *offset_ptr;
    const uint8_t *cursor = buffer + current_offset;
    if (current_offset + IPC_LOGIC_MASTER_TIMESYNC_SIZE > total_buffer_len) {
        LOG_ERROR("%sOut of bounds reading IPC_LOGIC_MASTER_TIMESYNC.", label);
        return FAILURE_OOBUF;
    }
    ipc_logic_master_timesync_t *payload = p->payload.ipc_logic_master_timesync;
    payload->session_index = *cursor++;
    payload->first_start = *cursor++;
    uint64_t deadline_be;
    memcpy(&deadline_be, cursor, sizeof(deadline_be));
    payload->next_timesync_deadline = be64toh(deadline_be);
    cursor += sizeof(deadline_be);
    current_offset += IPC_LOGIC_MASTER_TIMESYNC_SIZE;
    *offset_ptr = current_offset;
    return SUCCESS;
}

static inline ipc_protocol_t_status_t ipc_prepare_cmd_logic_master_timesync(
        const char *label,
        oritlsf_pool_t *pool,
        worker_type_t wot,
        uint8_t index,
        uint8_t session_index,
        uint8_t first_start,
        uint64_t next_timesync_deadline
        )
{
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
    result.r_ipc_protocol_t->type = IPC_LOGIC_MASTER_TIMESYNC;
    ipc_logic_master_timesync_t *payload = (ipc_logic_master_timesync_t *)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_logic_master_timesync_t));
    if (!payload) {
        LOG_ERROR("%sFailed to allocate ipc_logic_master_timesync_t payload. %s", label, strerror(errno));
        CLOSE_IPC_PROTOCOL(pool, &result.r_ipc_protocol_t);
        return result;
    }
    payload->session_index = session_index;
    payload->first_start = first_start;
    payload->next_timesync_deadline = next_timesync_deadline;
    result.r_ipc_protocol_t->payload.ipc_logic_master_timesync = payload;
    result.status = SUCCESS;
    return result;
}

#endif
