#ifndef IPC_LOGIC_LOGIC_LISTAB_H
#define IPC_LOGIC_LOGIC_LISTAB_H

#include "ipc/protocol.h"
#include "log.h"
#include "utilities.h"

enum {
    IPC_LOGIC_LOGIC_LISTAB_SIZE = 7 * sizeof(uint8_t) + sizeof(uint64_t) + SOCKADDR_IN6_SIZE +
                                 sizeof(uint64_t) + DOUBLE_ARRAY_SIZE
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
    if (*offset > buffer_size || IPC_LOGIC_LOGIC_LISTAB_SIZE > buffer_size - *offset) {
        return FAILURE_OOBUF;
    }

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
    const uint64_t try_count_be = htobe64(payload->try_count);
    memcpy(cursor, &try_count_be, sizeof(try_count_be));
    cursor += sizeof(try_count_be);
    double_to_uint8_be(payload->rtt, cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    *offset += IPC_LOGIC_LOGIC_LISTAB_SIZE;
    return SUCCESS;
}

static inline status_t ipc_deserialize_logic_logic_listab(const char *label, ipc_protocol_t *p, const uint8_t *buffer, size_t len, size_t *offset) {
    if (!p || !p->payload.ipc_logic_logic_listab || !buffer || !offset) {
        LOG_ERROR("%sInvalid IPC_LOGIC_LOGIC_LISTAB input.", label);
        return FAILURE_IPYLD;
    }
    if (*offset > len || len - *offset != IPC_LOGIC_LOGIC_LISTAB_SIZE) {
        return FAILURE_OOBUF;
    }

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
    uint64_t try_count_be;
    memcpy(&try_count_be, cursor, sizeof(try_count_be));
    payload->try_count = be64toh(try_count_be);
    cursor += sizeof(try_count_be);
    payload->rtt = uint8_be_to_double(cursor);
    cursor += DOUBLE_ARRAY_SIZE;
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
