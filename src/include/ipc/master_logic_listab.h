#ifndef IPC_MASTER_LOGIC_LISTAB_H
#define IPC_MASTER_LOGIC_LISTAB_H

#include "ipc/protocol.h"
#include "log.h"
#include "utilities.h"

enum {
    IPC_MASTER_LOGIC_LISTAB_FIXED_SIZE = sizeof(uint8_t) + sizeof(uint64_t) + SOCKADDR_IN6_SIZE +
                                        sizeof(uint64_t) + DOUBLE_ARRAY_SIZE +
                                        2 * sizeof(uint8_t) + 3 * DOUBLE_ARRAY_SIZE +
                                        2 * sizeof(uint8_t) + 3 * DOUBLE_ARRAY_SIZE +
                                        2 * sizeof(uint16_t)
};

static inline bool ipc_master_logic_listab_valid(const ipc_master_logic_listab_t *payload) {
    return payload->remote_addr.sin6_family == AF_INET6 &&
        payload->retry_samples_len <= KALMAN_CALIBRATION_SAMPLES &&
        payload->rtt_samples_len <= KALMAN_CALIBRATION_SAMPLES &&
        (payload->operation_type == LOP_ADD || payload->operation_type == LOP_EDIT ||
         payload->operation_type == LOP_DELETE);
}

static inline size_t ipc_master_logic_listab_samples_size(const ipc_master_logic_listab_t *payload) {
    return ((size_t)payload->retry_samples_len + (size_t)payload->rtt_samples_len) * sizeof(double);
}

static inline size_t ipc_master_logic_listab_size(const ipc_master_logic_listab_t *payload) {
    return IPC_MASTER_LOGIC_LISTAB_FIXED_SIZE + ipc_master_logic_listab_samples_size(payload);
}

/* Satu FAM dibagi dua: retry samples lalu rtt samples. */
static inline double *ipc_master_logic_listab_rtt_samples(ipc_master_logic_listab_t *payload) {
    return payload->kalman_calibration_samples + payload->retry_samples_len;
}

static inline const double *ipc_master_logic_listab_rtt_samples_const(const ipc_master_logic_listab_t *payload) {
    return payload->kalman_calibration_samples + payload->retry_samples_len;
}

static inline status_t ipc_serialize_master_logic_listab(const char *label, const ipc_master_logic_listab_t *payload, uint8_t *buffer, size_t buffer_size, size_t *offset) {
    if (!payload || !buffer || !offset || !ipc_master_logic_listab_valid(payload)) {
        LOG_ERROR("%sInvalid IPC_MASTER_LOGIC_LISTAB payload.", label);
        return FAILURE_IPYLD;
    }
    const size_t total_size = ipc_master_logic_listab_size(payload);
    if (*offset > buffer_size || total_size > buffer_size - *offset) {
        return FAILURE_OOBUF;
    }

    uint8_t *cursor = buffer + *offset;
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
    *cursor++ = payload->retry_first_check;
    *cursor++ = payload->retry_kalman_initialized_count;
    double_to_uint8_be(payload->retry_initial_value, cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    double_to_uint8_be(payload->retry_temp_ewma_value, cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    double_to_uint8_be(payload->retry_value_prediction, cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    *cursor++ = payload->rtt_first_check;
    *cursor++ = payload->rtt_kalman_initialized_count;
    double_to_uint8_be(payload->rtt_initial_value, cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    double_to_uint8_be(payload->rtt_temp_ewma_value, cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    double_to_uint8_be(payload->rtt_value_prediction, cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    const uint16_t retry_len_be = htobe16(payload->retry_samples_len);
    const uint16_t rtt_len_be = htobe16(payload->rtt_samples_len);
    memcpy(cursor, &retry_len_be, sizeof(retry_len_be));
    cursor += sizeof(retry_len_be);
    memcpy(cursor, &rtt_len_be, sizeof(rtt_len_be));
    cursor += sizeof(rtt_len_be);
    const size_t retry_bytes = (size_t)payload->retry_samples_len * sizeof(double);
    const size_t rtt_bytes = (size_t)payload->rtt_samples_len * sizeof(double);
    memcpy(cursor, payload->kalman_calibration_samples, retry_bytes);
    cursor += retry_bytes;
    memcpy(cursor, ipc_master_logic_listab_rtt_samples_const(payload), rtt_bytes);
    cursor += rtt_bytes;
    *offset += total_size;
    return SUCCESS;
}

static inline status_t ipc_deserialize_master_logic_listab(const char *label, ipc_protocol_t *p, const uint8_t *buffer, size_t len, size_t *offset) {
    if (!p || !p->payload.ipc_master_logic_listab || !buffer || !offset) {
        LOG_ERROR("%sInvalid IPC_MASTER_LOGIC_LISTAB input.", label);
        return FAILURE_IPYLD;
    }
    if (*offset > len || len - *offset < IPC_MASTER_LOGIC_LISTAB_FIXED_SIZE) {
        return FAILURE_OOBUF;
    }

    ipc_master_logic_listab_t *payload = p->payload.ipc_master_logic_listab;
    const uint8_t *cursor = buffer + *offset;
    payload->operation_type = (listop_type_t)*cursor++;
    uint64_t id_connection_be;
    memcpy(&id_connection_be, cursor, sizeof(id_connection_be));
    payload->id_connection = be64toh(id_connection_be);
    cursor += sizeof(id_connection_be);
    deserialize_sockaddr_in6(cursor, &payload->remote_addr);
#if !defined(__linux__)
    payload->remote_addr.sin6_len = sizeof(payload->remote_addr);
#endif
    if (!ipc_master_logic_listab_valid(payload)) {
        LOG_ERROR("%sInvalid IPC_MASTER_LOGIC_LISTAB address or operation.", label);
        return FAILURE_IPYLD;
    }
    cursor += SOCKADDR_IN6_SIZE;
    uint64_t try_count_be;
    memcpy(&try_count_be, cursor, sizeof(try_count_be));
    payload->try_count = be64toh(try_count_be);
    cursor += sizeof(try_count_be);
    payload->rtt = uint8_be_to_double(cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    payload->retry_first_check = *cursor++;
    payload->retry_kalman_initialized_count = *cursor++;
    payload->retry_initial_value = uint8_be_to_double(cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    payload->retry_temp_ewma_value = uint8_be_to_double(cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    payload->retry_value_prediction = uint8_be_to_double(cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    payload->rtt_first_check = *cursor++;
    payload->rtt_kalman_initialized_count = *cursor++;
    payload->rtt_initial_value = uint8_be_to_double(cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    payload->rtt_temp_ewma_value = uint8_be_to_double(cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    payload->rtt_value_prediction = uint8_be_to_double(cursor);
    cursor += DOUBLE_ARRAY_SIZE;
    uint16_t retry_len_be;
    uint16_t rtt_len_be;
    memcpy(&retry_len_be, cursor, sizeof(retry_len_be));
    cursor += sizeof(retry_len_be);
    memcpy(&rtt_len_be, cursor, sizeof(rtt_len_be));
    cursor += sizeof(rtt_len_be);
    payload->retry_samples_len = be16toh(retry_len_be);
    payload->rtt_samples_len = be16toh(rtt_len_be);
    if (!ipc_master_logic_listab_valid(payload)) {
        LOG_ERROR("%sInvalid IPC_MASTER_LOGIC_LISTAB sample length.", label);
        return FAILURE_IPYLD;
    }
    if (len - *offset != ipc_master_logic_listab_size(payload)) {
        LOG_ERROR("%sUkuran payload IPC_MASTER_LOGIC_LISTAB tidak valid.", label);
        return FAILURE_OOBUF;
    }
    const size_t retry_bytes = (size_t)payload->retry_samples_len * sizeof(double);
    const size_t rtt_bytes = (size_t)payload->rtt_samples_len * sizeof(double);
    memcpy(payload->kalman_calibration_samples, cursor, retry_bytes);
    cursor += retry_bytes;
    memcpy(ipc_master_logic_listab_rtt_samples(payload), cursor, rtt_bytes);
    cursor += rtt_bytes;
    *offset += ipc_master_logic_listab_size(payload);
    return SUCCESS;
}

static inline ipc_protocol_t_status_t ipc_prepare_cmd_master_logic_listab(
        const char *label,
        oritlsf_pool_t *pool,
        worker_type_t wot,
        uint8_t index,
        listop_type_t operation_type,
        uint64_t id_connection,
        const struct sockaddr_in6 *remote_addr,
        uint64_t try_count,
        double rtt,
        uint8_t retry_first_check,
        uint8_t retry_kalman_initialized_count,
        double retry_initial_value,
        double retry_temp_ewma_value,
        double retry_value_prediction,
        uint8_t rtt_first_check,
        uint8_t rtt_kalman_initialized_count,
        double rtt_initial_value,
        double rtt_temp_ewma_value,
        double rtt_value_prediction,
        uint16_t retry_samples_len,
        uint16_t rtt_samples_len,
        const double *retry_samples,
        const double *rtt_samples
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
    result.r_ipc_protocol_t->type = IPC_MASTER_LOGIC_LISTAB;
    ipc_master_logic_listab_t *payload = (ipc_master_logic_listab_t *)oritlsf_calloc(__FILE__, __LINE__, pool, 1,
            sizeof(ipc_master_logic_listab_t) + ((size_t)retry_samples_len + (size_t)rtt_samples_len) * sizeof(double));
    if (!payload) {
        LOG_ERROR("%sFailed to allocate ipc_master_logic_listab_t payload. %s", label, strerror(errno));
        CLOSE_IPC_PROTOCOL(pool, &result.r_ipc_protocol_t);
        return result;
    }
    payload->operation_type = operation_type;
    payload->id_connection = id_connection;
    memcpy(&payload->remote_addr, remote_addr, SOCKADDR_IN6_SIZE);
    payload->try_count = try_count;
    payload->rtt = rtt;
    payload->retry_first_check = retry_first_check;
    payload->retry_kalman_initialized_count = retry_kalman_initialized_count;
    payload->retry_initial_value = retry_initial_value;
    payload->retry_temp_ewma_value = retry_temp_ewma_value;
    payload->retry_value_prediction = retry_value_prediction;
    payload->rtt_first_check = rtt_first_check;
    payload->rtt_kalman_initialized_count = rtt_kalman_initialized_count;
    payload->rtt_initial_value = rtt_initial_value;
    payload->rtt_temp_ewma_value = rtt_temp_ewma_value;
    payload->rtt_value_prediction = rtt_value_prediction;
    payload->retry_samples_len = retry_samples_len;
    payload->rtt_samples_len = rtt_samples_len;
    const size_t retry_bytes = (size_t)retry_samples_len * sizeof(double);
    const size_t rtt_bytes = (size_t)rtt_samples_len * sizeof(double);
    memcpy(payload->kalman_calibration_samples, retry_samples, retry_bytes);
    memcpy(ipc_master_logic_listab_rtt_samples(payload), rtt_samples, rtt_bytes);
    result.r_ipc_protocol_t->payload.ipc_master_logic_listab = payload;
    result.status = SUCCESS;
    return result;
}

#endif
