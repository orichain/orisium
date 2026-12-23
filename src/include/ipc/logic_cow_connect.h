#ifndef IPC_LOGIC_COW_SESSION_H
#define IPC_LOGIC_COW_SESSION_H

#include "ipc/protocol.h"
#include "log.h"
#include "utilities.h"

enum {
    IPC_LOGIC_COW_SESSION_SIZE = 8 * sizeof(uint8_t) + sizeof(uint64_t) + SOCKADDR_IN6_SIZE
};

static inline status_t ipc_serialize_logic_cow_connect(
        const char *label, const ipc_logic_cow_session_t *payload,
        uint8_t *buffer, size_t buffer_size, size_t *offset)
{
    if (!payload || !buffer || !offset || payload->remote_addr.sin6_family != AF_INET6) {
        LOG_ERROR("%sInvalid IPC_LOGIC_COW_SESSION payload.", label);
        return FAILURE_IPYLD;
    }
    if (*offset > buffer_size || IPC_LOGIC_COW_SESSION_SIZE > buffer_size - *offset) {
        return FAILURE_OOBUF;
    }

    uint8_t *cursor = buffer + *offset;
    *cursor++ = (uint8_t)payload->src_wot;
    *cursor++ = payload->src_index;
    *cursor++ = payload->src_session_index;
    *cursor++ = (uint8_t)payload->dst_wot;
    *cursor++ = payload->dst_index;
    *cursor++ = payload->dst_session_index;
    *cursor++ = payload->session_index;
    *cursor++ = (uint8_t)payload->connection_type;

    const uint64_t id_connection_be = htobe64(payload->id_connection);
    memcpy(cursor, &id_connection_be, sizeof(id_connection_be));
    cursor += sizeof(id_connection_be);
    serialize_sockaddr_in6(&payload->remote_addr, cursor);
    *offset += IPC_LOGIC_COW_SESSION_SIZE;
    return SUCCESS;
}

static inline status_t ipc_deserialize_logic_cow_connect(
        const char *label, ipc_protocol_t *p, const uint8_t *buffer, size_t len, size_t *offset)
{
    if (!p || !p->payload.ipc_logic_cow_session || !buffer || !offset) {
        LOG_ERROR("%sInvalid IPC_LOGIC_COW_SESSION input.", label);
        return FAILURE_IPYLD;
    }
    if (*offset > len || len - *offset != IPC_LOGIC_COW_SESSION_SIZE) {
        return FAILURE_OOBUF;
    }

    ipc_logic_cow_session_t *payload = p->payload.ipc_logic_cow_session;
    const uint8_t *cursor = buffer + *offset;
    payload->src_wot = (worker_type_t)*cursor++;
    payload->src_index = *cursor++;
    payload->src_session_index = *cursor++;
    payload->dst_wot = (worker_type_t)*cursor++;
    payload->dst_index = *cursor++;
    payload->dst_session_index = *cursor++;
    payload->session_index = *cursor++;
    payload->connection_type = (cowsession_type_t)*cursor++;

    uint64_t id_connection_be;
    memcpy(&id_connection_be, cursor, sizeof(id_connection_be));
    payload->id_connection = be64toh(id_connection_be);
    cursor += sizeof(id_connection_be);
    deserialize_sockaddr_in6(cursor, &payload->remote_addr);
    if (payload->remote_addr.sin6_family != AF_INET6) {
        LOG_ERROR("%sInvalid IPC_LOGIC_COW_SESSION address family.", label);
        return FAILURE_IPYLD;
    }
#if !defined(__linux__)
    payload->remote_addr.sin6_len = sizeof(payload->remote_addr);
#endif
    *offset += IPC_LOGIC_COW_SESSION_SIZE;
    return SUCCESS;
}

static inline ipc_protocol_t_status_t ipc_prepare_cmd_logic_cow_connect(
        const char *label,
        oritlsf_pool_t *pool,
        worker_type_t wot,
        uint8_t index,
        worker_type_t src_wot,
        uint8_t src_index,
        uint8_t src_session_index,
        worker_type_t dst_wot,
        uint8_t dst_index,
        uint8_t dst_session_index,
        uint8_t session_index,
        cowsession_type_t connection_type,
        uint64_t id_connection,
        const struct sockaddr_in6 *remote_addr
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
    result.r_ipc_protocol_t->type = IPC_LOGIC_COW_SESSION;
    ipc_logic_cow_session_t *payload = (ipc_logic_cow_session_t *)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_logic_cow_session_t));
    if (!payload) {
        LOG_ERROR("%sFailed to allocate ipc_logic_cow_session_t payload. %s", label, strerror(errno));
        CLOSE_IPC_PROTOCOL(pool, &result.r_ipc_protocol_t);
        return result;
    }
    payload->src_wot = src_wot;
    payload->src_index = src_index;
    payload->src_session_index = src_session_index;
    payload->dst_wot = dst_wot;
    payload->dst_index = dst_index;
    payload->dst_session_index = dst_session_index;
    payload->session_index = session_index;
    payload->connection_type = connection_type;
    payload->id_connection = id_connection;
    memcpy(&payload->remote_addr, remote_addr, SOCKADDR_IN6_SIZE);
    result.r_ipc_protocol_t->payload.ipc_logic_cow_session = payload;
    result.status = SUCCESS;
    return result;
}

#endif
