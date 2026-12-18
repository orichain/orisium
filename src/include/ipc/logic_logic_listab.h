#ifndef IPC_LOGIC_LOGIC_LISTAB_H
#define IPC_LOGIC_LOGIC_LISTAB_H

#include "ipc/protocol.h"
#include "log.h"
#include "utilities.h"

enum {
    IPC_LOGIC_LOGIC_LISTAB_SIZE = 7 * sizeof(uint8_t) + sizeof(uint64_t) + SOCKADDR_IN6_SIZE +
                                 3 * DOUBLE_ARRAY_SIZE + 5 * sizeof(uint64_t)
};

static inline bool ipc_logic_logic_listab_valid(const ipc_logic_logic_listab_t *payload) {
    return payload->remote_addr.sin6_family == AF_INET6 &&
        (payload->operation_type == LOP_ADD || payload->operation_type == LOP_EDIT ||
         payload->operation_type == LOP_DELETE);
}

static inline status_t ipc_serialize_logic_logic_listab(const char *label, const ipc_logic_logic_listab_t *payload, uint8_t *buffer, size_t buffer_size, size_t *offset) {
    if (!payload || !buffer || !offset || !ipc_logic_logic_listab_valid(payload)) {
        LOG_ERROR("%sInvalid IPC_LOGIC_LOGIC_LISTAB payload.", label);
        return FAILURE_IPYLD;
    }
    if (*offset > buffer_size || IPC_LOGIC_LOGIC_LISTAB_SIZE > buffer_size - *offset) return FAILURE_OOBUF;

    uint8_t *cursor = buffer + *offset;
    *cursor++ = (uint8_t)payload->src_wot;
    *cursor++ = payload->src_index;
    *cursor++ = payload->src_session_index;
    *cursor++ = (uint8_t)payload->dst_wot;
    *cursor++ = payload->dst_index;
    *cursor++ = payload->dst_session_index;
    *cursor++ = (uint8_t)payload->operation_type;
    const uint64_t id_connection_be = htobe64(payload->id_connection);
    memcpy(cursor, &id_connection_be, sizeof(id_connection_be));
    cursor += sizeof(id_connection_be);
    serialize_sockaddr_in6(&payload->remote_addr, cursor);
    cursor += SOCKADDR_IN6_SIZE;
    double_to_uint8_be(payload->hb_interval, cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    double_to_uint8_be(payload->sum_hb_interval, cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    double_to_uint8_be(payload->count_ack, cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    const uint64_t times_be[] = {
        htobe64(payload->last_ack),
        htobe64(payload->last_checkhealthy),
        htobe64(payload->last_task_started),
        htobe64(payload->last_task_finished),
        htobe64(payload->longest_task_time),
    };
    memcpy(cursor, times_be, sizeof(times_be));
    *offset += IPC_LOGIC_LOGIC_LISTAB_SIZE;
    return SUCCESS;
}

static inline status_t ipc_deserialize_logic_logic_listab(const char *label, ipc_protocol_t *p, const uint8_t *buffer, size_t len, size_t *offset) {
    if (!p || !p->payload.ipc_logic_logic_listab || !buffer || !offset) {
        LOG_ERROR("%sInvalid IPC_LOGIC_LOGIC_LISTAB input.", label);
        return FAILURE_IPYLD;
    }
    if (*offset > len || len - *offset != IPC_LOGIC_LOGIC_LISTAB_SIZE) return FAILURE_OOBUF;

    ipc_logic_logic_listab_t *payload = p->payload.ipc_logic_logic_listab;
    const uint8_t *cursor = buffer + *offset;
    payload->src_wot = (worker_type_t)*cursor++;
    payload->src_index = *cursor++;
    payload->src_session_index = *cursor++;
    payload->dst_wot = (worker_type_t)*cursor++;
    payload->dst_index = *cursor++;
    payload->dst_session_index = *cursor++;
    payload->operation_type = (listop_type_t)*cursor++;
    uint64_t id_connection_be;
    memcpy(&id_connection_be, cursor, sizeof(id_connection_be));
    payload->id_connection = be64toh(id_connection_be);
    cursor += sizeof(id_connection_be);
    deserialize_sockaddr_in6(cursor, &payload->remote_addr);
#if !defined(__linux__)
    payload->remote_addr.sin6_len = sizeof(payload->remote_addr);
#endif
    if (!ipc_logic_logic_listab_valid(payload)) {
        LOG_ERROR("%sInvalid IPC_LOGIC_LOGIC_LISTAB address or operation.", label);
        return FAILURE_IPYLD;
    }
    cursor += SOCKADDR_IN6_SIZE;
    payload->hb_interval = uint8_be_to_double(cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    payload->sum_hb_interval = uint8_be_to_double(cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    payload->count_ack = uint8_be_to_double(cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    uint64_t times_be[5];
    memcpy(times_be, cursor, sizeof(times_be));
    payload->last_ack = be64toh(times_be[0]);
    payload->last_checkhealthy = be64toh(times_be[1]);
    payload->last_task_started = be64toh(times_be[2]);
    payload->last_task_finished = be64toh(times_be[3]);
    payload->longest_task_time = be64toh(times_be[4]);
    *offset += IPC_LOGIC_LOGIC_LISTAB_SIZE;
    return SUCCESS;
}

static inline ipc_protocol_t_status_t ipc_prepare_cmd_logic_logic_listab(
        const char *label, oritlsf_pool_t *pool, worker_type_t wot, uint8_t index,
        const ipc_logic_logic_listab_t *entry)
{
    ipc_protocol_t_status_t result = { .status = FAILURE };
    if (!entry || !ipc_logic_logic_listab_valid(entry)) {
        LOG_ERROR("%sInvalid IPC_LOGIC_LOGIC_LISTAB payload.", label);
        return result;
    }
    ipc_protocol_t *p = oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(*p));
    if (!p) {
        LOG_ERROR("%sFailed to allocate LISTAB protocol.", label);
        return result;
    }
    p->version[0] = IPC_VERSION_MAJOR;
    p->version[1] = IPC_VERSION_MINOR;
    p->wot = wot;
    p->index = index;
    p->type = IPC_LOGIC_LOGIC_LISTAB;
    ipc_logic_logic_listab_t *payload = oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(*payload));
    if (!payload) {
        LOG_ERROR("%sFailed to allocate LISTAB payload.", label);
        CLOSE_IPC_PROTOCOL(pool, &p);
        return result;
    }
    *payload = *entry;
    p->payload.ipc_logic_logic_listab = payload;
    result.r_ipc_protocol_t = p;
    result.status = SUCCESS;
    return result;
}

#endif
