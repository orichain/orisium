#ifndef IPC_MASTER_LOGIC_IDCONN_H
#define IPC_MASTER_LOGIC_IDCONN_H

#include "ipc/protocol.h"
#include "log.h"
#include "types.h"
#include "utilities.h"

enum {
    IPC_MASTER_LOGIC_IDCONN_SIZE = 2 * sizeof(uint8_t) + sizeof(uint64_t) + SOCKADDR_IN6_SIZE + 3 * sizeof(uint8_t) + DOUBLE_ARRAY_SIZE
};

static inline bool ipc_master_logic_idconn_valid(const ipc_master_logic_idconn_t *payload) {
    return payload->remote_addr.sin6_family == AF_INET6 &&
        (payload->connection_type == CCN_AB_TIMESYNC || payload->connection_type == CDCN_AB_TIMESYNC) &&
        (payload->operation_type == IOP_ADD || payload->operation_type == IOP_DELETE_TIMEOUT ||
         payload->operation_type == IOP_DELETE);
}

static inline status_t ipc_serialize_master_logic_idconn(const char *label, const ipc_master_logic_idconn_t *payload, uint8_t *buffer, size_t buffer_size, size_t *offset) {
    if (!payload || !buffer || !offset || !ipc_master_logic_idconn_valid(payload)) {
        LOG_ERROR("%sInvalid IPC_MASTER_LOGIC_IDCONN payload.", label);
        return FAILURE_IPYLD;
    }
    if (*offset > buffer_size || IPC_MASTER_LOGIC_IDCONN_SIZE > buffer_size - *offset) {
        return FAILURE_OOBUF;
    }

    uint8_t *cursor = buffer + *offset;
    *cursor++ = (uint8_t)payload->operation_type;
    *cursor++ = (uint8_t)payload->connection_type;
    const uint64_t id_connection_be = htobe64(payload->id_connection);
    memcpy(cursor, &id_connection_be, sizeof(id_connection_be));
    cursor += sizeof(id_connection_be);
    serialize_sockaddr_in6(&payload->remote_addr, cursor);
    cursor += SOCKADDR_IN6_SIZE;
    *cursor++ = (uint8_t)payload->src_wot;
    *cursor++ = payload->src_index;
    *cursor++ = payload->src_session_index;
    double_to_uint8_be(payload->rtt, cursor);
    *offset += IPC_MASTER_LOGIC_IDCONN_SIZE;
    return SUCCESS;
}

static inline status_t ipc_deserialize_master_logic_idconn(const char *label, ipc_protocol_t *p, const uint8_t *buffer, size_t len, size_t *offset) {
    if (!p || !p->payload.ipc_master_logic_idconn || !buffer || !offset) {
        LOG_ERROR("%sInvalid IPC_MASTER_LOGIC_IDCONN input.", label);
        return FAILURE_IPYLD;
    }
    if (*offset > len || len - *offset != IPC_MASTER_LOGIC_IDCONN_SIZE) {
        return FAILURE_OOBUF;
    }

    ipc_master_logic_idconn_t *payload = p->payload.ipc_master_logic_idconn;
    const uint8_t *cursor = buffer + *offset;
    payload->operation_type = (idcop_type_t)*cursor++;
    payload->connection_type = (cowsession_type_t)*cursor++;
    uint64_t id_connection_be;
    memcpy(&id_connection_be, cursor, sizeof(id_connection_be));
    payload->id_connection = be64toh(id_connection_be);
    cursor += sizeof(id_connection_be);
    deserialize_sockaddr_in6(cursor, &payload->remote_addr);
    cursor += SOCKADDR_IN6_SIZE;
    payload->src_wot = (worker_type_t)*cursor++;
    payload->src_index = *cursor++;
    payload->src_session_index = *cursor++;
    payload->rtt = uint8_be_to_double(cursor);
    if (!ipc_master_logic_idconn_valid(payload)) {
        LOG_ERROR("%sInvalid IPC_MASTER_LOGIC_IDCONN payload.", label);
        return FAILURE_IPYLD;
    }
#if !defined(__linux__)
    payload->remote_addr.sin6_len = sizeof(payload->remote_addr);
#endif
    *offset += IPC_MASTER_LOGIC_IDCONN_SIZE;
    return SUCCESS;
}

static inline ipc_protocol_t_status_t ipc_prepare_cmd_master_logic_idconn(
        const char *label,
        oritlsf_pool_t *pool,
        worker_type_t wot,
        uint8_t index,
        idcop_type_t operation_type,
        cowsession_type_t connection_type,
        uint64_t id_connection,
        const struct sockaddr_in6 *remote_addr,
        worker_type_t src_wot,
        uint8_t src_index,
        uint8_t src_session_index,
        double rtt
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
    result.r_ipc_protocol_t->type = IPC_MASTER_LOGIC_IDCONN;
    ipc_master_logic_idconn_t *payload = (ipc_master_logic_idconn_t *)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_master_logic_idconn_t));
    if (!payload) {
        LOG_ERROR("%sFailed to allocate ipc_master_logic_idconn_t payload. %s", label, strerror(errno));
        CLOSE_IPC_PROTOCOL(pool, &result.r_ipc_protocol_t);
        return result;
    }
    payload->operation_type = operation_type;
    payload->connection_type = connection_type;
    payload->id_connection = id_connection;
    memcpy(&payload->remote_addr, remote_addr, SOCKADDR_IN6_SIZE);
    payload->src_wot = src_wot;
    payload->src_index = src_index;
    payload->src_session_index = src_session_index;
    payload->rtt = rtt;
    result.r_ipc_protocol_t->payload.ipc_master_logic_idconn = payload;
    result.status = SUCCESS;
    return result;
}

#endif
