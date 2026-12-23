#ifndef MASTER_WORKER_IPC_RELAY_H
#define MASTER_WORKER_IPC_RELAY_H

#include "ipc.h"
#include "ipc/master_worker_info.h"
#include "master/master.h"
#include "orilink/protocol.h"
#include "types.h"

static inline status_t relay_worker_master_worker_info(
        const char *label,
        master_context_t *master_ctx,
        worker_type_t wot,
        uint8_t index,
        worker_type_t src_wot,
        uint8_t src_index,
        uint8_t src_session_index,
        uint8_t dst_session_index,
        info_type_t flag
        )
{
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (session == NULL) {
        return FAILURE;
    }
    worker_rekeying_t *rekeying = session->rekeying;
    uds_pair_pid_t *upp = session->upp;
    et_buffer_t *buffer = session->buffer;
    worker_security_t *security = session->security;
    const char *worker_name = "UNKNOWN";
    worker_name = get_worker_name(wot);
    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_worker_worker_info(
            label,
            &master_ctx->oritlsf_pool,
            wot,
            index,
            src_wot,
            src_index,
            src_session_index,
            wot,
            index,
            dst_session_index,
            flag
            );
    if (cmd_result.status != SUCCESS) {
        return FAILURE;
    }
    if (rekeying->is_rekeying) {
        if (ipc_add_tail_protocol_queue(label, &master_ctx->oritlsf_pool, wot, index, &upp->uds[0], buffer, cmd_result.r_ipc_protocol_t, &rekeying->rekeying_queue_head, &rekeying->rekeying_queue_tail) != SUCCESS) {
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        }
    } else {
        ssize_t_status_t send_result = send_ipc_protocol_message(
                label,
                &master_ctx->oritlsf_pool,
                security->aes_key,
                security->mac_key,
                security->local_nonce,
                &security->local_ctr,
                &upp->uds[0],
                buffer,
                cmd_result.r_ipc_protocol_t
                );
        if (send_result.status != SUCCESS) {
            LOG_ERROR("%sFailed to sent relay_worker_master_worker_info to %s.", label, worker_name);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        } else {
            LOG_DEBUG("%sSent relay_worker_master_worker_info to %s.", label, worker_name);
        }
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    }
    return SUCCESS;
}

static inline status_t relay_worker_master_worker_data(
        const char *label,
        master_context_t *master_ctx,
        worker_type_t wot,
        uint8_t index,
        worker_type_t src_wot,
        uint8_t src_index,
        uint8_t src_session_index,
        uint8_t dst_session_index,
        ipcdata_type_t datatype,
        uint16_t len,
        uint8_t *data
        )
{
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (session == NULL) {
        return FAILURE;
    }
    worker_rekeying_t *rekeying = session->rekeying;
    uds_pair_pid_t *upp = session->upp;
    et_buffer_t *buffer = session->buffer;
    worker_security_t *security = session->security;
    const char *worker_name = get_worker_name(wot);
    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_worker_worker_data(
            label,
            &master_ctx->oritlsf_pool,
            wot,
            index,
            src_wot,
            src_index,
            src_session_index,
            wot,
            index,
            dst_session_index,
            datatype,
            len,
            data
            );
    if (cmd_result.status != SUCCESS) {
        return FAILURE;
    }
    if (rekeying->is_rekeying) {
        if (ipc_add_tail_protocol_queue(label, &master_ctx->oritlsf_pool, wot, index, &upp->uds[0], buffer, cmd_result.r_ipc_protocol_t, &rekeying->rekeying_queue_head, &rekeying->rekeying_queue_tail) != SUCCESS) {
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        }
    } else {
        ssize_t_status_t send_result = send_ipc_protocol_message(
                label,
                &master_ctx->oritlsf_pool,
                security->aes_key,
                security->mac_key,
                security->local_nonce,
                &security->local_ctr,
                &upp->uds[0],
                buffer,
                cmd_result.r_ipc_protocol_t
                );
        if (send_result.status != SUCCESS) {
            LOG_ERROR("%sFailed to sent relay_worker_master_worker_data to %s.", label, worker_name);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        } else {
            LOG_DEBUG("%sSent relay_worker_master_worker_data to %s.", label, worker_name);
        }
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    }
    return SUCCESS;
}

static inline status_t relay_worker_master_worker_info_jabatan(
        const char *label,
        master_context_t *master_ctx,
        worker_type_t wot,
        uint8_t index,
        worker_type_t src_wot,
        uint8_t src_index,
        uint8_t src_session_index,
        uint8_t dst_session_index,
        jabatan_t jabatan
        )
{
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (session == NULL) {
        return FAILURE;
    }
    worker_rekeying_t *rekeying = session->rekeying;
    uds_pair_pid_t *upp = session->upp;
    et_buffer_t *buffer = session->buffer;
    worker_security_t *security = session->security;
    const char *worker_name = "UNKNOWN";
    worker_name = get_worker_name(wot);
    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_worker_worker_info_jabatan(
            label,
            &master_ctx->oritlsf_pool,
            wot,
            index,
            src_wot,
            src_index,
            src_session_index,
            wot,
            index,
            dst_session_index,
            jabatan
            );
    if (cmd_result.status != SUCCESS) {
        return FAILURE;
    }
    if (rekeying->is_rekeying) {
        if (ipc_add_tail_protocol_queue(label, &master_ctx->oritlsf_pool, wot, index, &upp->uds[0], buffer, cmd_result.r_ipc_protocol_t, &rekeying->rekeying_queue_head, &rekeying->rekeying_queue_tail) != SUCCESS) {
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        }
    } else {
        ssize_t_status_t send_result = send_ipc_protocol_message(
                label,
                &master_ctx->oritlsf_pool,
                security->aes_key,
                security->mac_key,
                security->local_nonce,
                &security->local_ctr,
                &upp->uds[0],
                buffer,
                cmd_result.r_ipc_protocol_t
                );
        if (send_result.status != SUCCESS) {
            LOG_ERROR("%sFailed to sent relay_worker_master_worker_info_jabatan to %s.", label, worker_name);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        } else {
            LOG_DEBUG("%sSent relay_worker_master_worker_info_jabatan to %s.", label, worker_name);
        }
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    }
    return SUCCESS;
}

static inline status_t relay_worker_master_jabatan_jobdesk(
        const char *label,
        master_context_t *master_ctx,
        worker_type_t wot,
        uint8_t index,
        worker_type_t src_wot,
        uint8_t src_index,
        uint8_t src_session_index,
        uint8_t dst_session_index,
        uint8_t last_task_finished
        )
{
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (session == NULL) {
        return FAILURE;
    }
    worker_rekeying_t *rekeying = session->rekeying;
    uds_pair_pid_t *upp = session->upp;
    et_buffer_t *buffer = session->buffer;
    worker_security_t *security = session->security;
    const char *worker_name = get_worker_name(wot);
    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_jabatan_jobdesk(
            label,
            &master_ctx->oritlsf_pool,
            wot,
            index,
            src_wot,
            src_index,
            src_session_index,
            wot,
            index,
            dst_session_index,
            last_task_finished
            );
    if (cmd_result.status != SUCCESS) {
        return FAILURE;
    }
    if (rekeying->is_rekeying) {
        if (ipc_add_tail_protocol_queue(label, &master_ctx->oritlsf_pool, wot, index, &upp->uds[0], buffer, cmd_result.r_ipc_protocol_t, &rekeying->rekeying_queue_head, &rekeying->rekeying_queue_tail) != SUCCESS) {
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        }
    } else {
        ssize_t_status_t send_result = send_ipc_protocol_message(
                label,
                &master_ctx->oritlsf_pool,
                security->aes_key,
                security->mac_key,
                security->local_nonce,
                &security->local_ctr,
                &upp->uds[0],
                buffer,
                cmd_result.r_ipc_protocol_t
                );
        if (send_result.status != SUCCESS) {
            LOG_ERROR("%sFailed to sent relay_worker_master_jabatan_jobdesk to %s.", label, worker_name);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        } else {
            LOG_DEBUG("%sSent relay_worker_master_jabatan_jobdesk to %s.", label, worker_name);
        }
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    }
    return SUCCESS;
}

static inline status_t relay_worker_master_logic_logic_timesync(
        const char *label,
        master_context_t *master_ctx,
        worker_type_t wot,
        uint8_t index,
        worker_type_t src_wot,
        uint8_t src_index,
        uint8_t src_session_index,
        uint8_t dst_session_index,
        uint8_t first_start,
        uint64_t next_timesync_deadline
        )
{
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (session == NULL) {
        return FAILURE;
    }
    worker_rekeying_t *rekeying = session->rekeying;
    uds_pair_pid_t *upp = session->upp;
    et_buffer_t *buffer = session->buffer;
    worker_security_t *security = session->security;
    const char *worker_name = get_worker_name(wot);
    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_logic_logic_timesync(
            label,
            &master_ctx->oritlsf_pool,
            wot,
            index,
            src_wot,
            src_index,
            src_session_index,
            wot,
            index,
            dst_session_index,
            first_start,
            next_timesync_deadline
            );
    if (cmd_result.status != SUCCESS) {
        return FAILURE;
    }
    if (rekeying->is_rekeying) {
        if (ipc_add_tail_protocol_queue(label, &master_ctx->oritlsf_pool, wot, index, &upp->uds[0], buffer, cmd_result.r_ipc_protocol_t, &rekeying->rekeying_queue_head, &rekeying->rekeying_queue_tail) != SUCCESS) {
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        }
    } else {
        ssize_t_status_t send_result = send_ipc_protocol_message(
                label,
                &master_ctx->oritlsf_pool,
                security->aes_key,
                security->mac_key,
                security->local_nonce,
                &security->local_ctr,
                &upp->uds[0],
                buffer,
                cmd_result.r_ipc_protocol_t
                );
        if (send_result.status != SUCCESS) {
            LOG_ERROR("%sFailed to sent relay_worker_master_logic_logic_timesync to %s.", label, worker_name);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        } else {
            LOG_DEBUG("%sSent relay_worker_master_logic_logic_timesync to %s.", label, worker_name);
        }
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    }
    return SUCCESS;
}

static inline status_t relay_worker_master_logic_cow_connect(
        const char *label,
        master_context_t *master_ctx,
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
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (session == NULL) {
        return FAILURE;
    }
    worker_rekeying_t *rekeying = session->rekeying;
    uds_pair_pid_t *upp = session->upp;
    et_buffer_t *buffer = session->buffer;
    worker_security_t *security = session->security;
    const char *worker_name = "UNKNOWN";
    worker_name = get_worker_name(wot);
    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_logic_cow_connect(
            label,
            &master_ctx->oritlsf_pool,
            wot,
            index,
            src_wot,
            src_index,
            src_session_index,
            dst_wot,
            dst_index,
            dst_session_index,
            session_index,
            connection_type,
            id_connection,
            remote_addr
            );
    if (cmd_result.status != SUCCESS) {
        return FAILURE;
    }
    if (rekeying->is_rekeying) {
        if (ipc_add_tail_protocol_queue(label, &master_ctx->oritlsf_pool, wot, index, &upp->uds[0], buffer, cmd_result.r_ipc_protocol_t, &rekeying->rekeying_queue_head, &rekeying->rekeying_queue_tail) != SUCCESS) {
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        }
    } else {
        ssize_t_status_t send_result = send_ipc_protocol_message(
                label,
                &master_ctx->oritlsf_pool,
                security->aes_key,
                security->mac_key,
                security->local_nonce,
                &security->local_ctr,
                &upp->uds[0],
                buffer,
                cmd_result.r_ipc_protocol_t
                );
        if (send_result.status != SUCCESS) {
            LOG_ERROR("%sFailed to sent relay_worker_master_logic_cow_connect to %s.", label, worker_name);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        } else {
            LOG_DEBUG("%sSent relay_worker_master_logic_cow_connect to %s.", label, worker_name);
        }
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    }
    return SUCCESS;
}

static inline status_t relay_worker_master_logic_logic_listab(
        const char *label,
        master_context_t *master_ctx,
        worker_type_t wot,
        uint8_t index,
        worker_type_t src_wot,
        uint8_t src_index,
        uint8_t src_session_index,
        worker_type_t dst_wot,
        uint8_t dst_index,
        uint8_t dst_session_index,
        listop_type_t operation_type,
        uint64_t id_connection,
        const struct sockaddr_in6 *remote_addr,
        uint64_t try_count,
        double rtt
        )
{
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (session == NULL) {
        return FAILURE;
    }
    worker_rekeying_t *rekeying = session->rekeying;
    uds_pair_pid_t *upp = session->upp;
    et_buffer_t *buffer = session->buffer;
    worker_security_t *security = session->security;
    const char *worker_name = "UNKNOWN";
    worker_name = get_worker_name(wot);
    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_logic_logic_listab(
            label,
            &master_ctx->oritlsf_pool,
            wot,
            index,
            src_wot,
            src_index,
            src_session_index,
            dst_wot,
            dst_index,
            dst_session_index,
            operation_type,
            id_connection,
            remote_addr,
            try_count,
            rtt
            );
    if (cmd_result.status != SUCCESS) {
        return FAILURE;
    }
    if (rekeying->is_rekeying) {
        if (ipc_add_tail_protocol_queue(label, &master_ctx->oritlsf_pool, wot, index, &upp->uds[0], buffer, cmd_result.r_ipc_protocol_t, &rekeying->rekeying_queue_head, &rekeying->rekeying_queue_tail) != SUCCESS) {
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        }
    } else {
        ssize_t_status_t send_result = send_ipc_protocol_message(
                label,
                &master_ctx->oritlsf_pool,
                security->aes_key,
                security->mac_key,
                security->local_nonce,
                &security->local_ctr,
                &upp->uds[0],
                buffer,
                cmd_result.r_ipc_protocol_t
                );
        if (send_result.status != SUCCESS) {
            LOG_ERROR("%sFailed to sent relay_worker_master_logic_logic_listab to %s.", label, worker_name);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        } else {
            LOG_DEBUG("%sSent relay_worker_master_logic_logic_listab to %s.", label, worker_name);
        }
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    }
    return SUCCESS;
}

#endif
