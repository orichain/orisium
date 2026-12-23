#ifndef MASTER_IPC_WORKER_IPC_CMDS_H
#define MASTER_IPC_WORKER_IPC_CMDS_H

#include "ipc.h"
#include "ipc/master_worker_info.h"
#include "master/master.h"
#include "orilink/protocol.h"
#include "types.h"

static inline status_t master_worker_info(const char *label, master_context_t *master_ctx, worker_type_t wot, uint8_t index, info_type_t flag) {
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (session == NULL) {
        return FAILURE;
    }
    worker_security_t *security = session->security;
    uds_pair_pid_t *upp = session->upp;
    worker_rekeying_t *rekeying = session->rekeying;
    et_buffer_t *buffer = session->buffer;
    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_master_worker_info(label, &master_ctx->oritlsf_pool, wot, index, flag);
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
            LOG_ERROR("%sFailed to sent master_worker_info to worker.", label);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        } else {
            LOG_DEBUG("%sSent master_worker_info to worker.", label);
        }
        if (flag == IT_REKEYING) {
            rekeying->is_rekeying = true;
            security->hello1_rcvd = false;
            security->hello1_ack_sent = false;
            security->hello2_rcvd = false;
            security->hello2_ack_sent = false;
        }
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    }
    return SUCCESS;
}

static inline status_t master_workers_info(const char *label, master_context_t *master_ctx, info_type_t flag) {
    for (uint8_t i = 0; i < MAX_SIO_WORKERS; ++i) {
        if (master_worker_info(label, master_ctx, SIO, i, flag) != SUCCESS) {
            return FAILURE;
        }
    }
    for (uint8_t i = 0; i < MAX_LOGIC_WORKERS; ++i) {
        if (master_worker_info(label, master_ctx, LOGIC, i, flag) != SUCCESS) {
            return FAILURE;
        }
    }
    for (uint8_t i = 0; i < MAX_COW_WORKERS; ++i) {
        if (master_worker_info(label, master_ctx, COW, i, flag) != SUCCESS) {
            return FAILURE;
        }
    }
    for (uint8_t i = 0; i < MAX_DBR_WORKERS; ++i) {
        if (master_worker_info(label, master_ctx, DBR, i, flag) != SUCCESS) {
            return FAILURE;
        }
    }
    for (uint8_t i = 0; i < MAX_DBW_WORKERS; ++i) {
        if (master_worker_info(label, master_ctx, DBW, i, flag) != SUCCESS) {
            return FAILURE;
        }
    }
    return SUCCESS;
}

static inline status_t master_worker_hello1_ack(const char *label, master_context_t *master_ctx, worker_type_t wot, uint8_t index, worker_security_t *security, const char *worker_name, int *worker_uds_fd, uint8_t local_nonce[]) {
    if (!security || *worker_uds_fd == -1) {
        return FAILURE;
    }
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (session == NULL) {
        return FAILURE;
    }
    et_buffer_t *buffer = session->buffer;
    uint8_t *kem_ciphertext = security->kem_ciphertext;
    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_master_worker_hello1_ack(
            label,
            &master_ctx->oritlsf_pool,
            wot,
            index,
            local_nonce,
            kem_ciphertext
            );
    if (cmd_result.status != SUCCESS) {
        return FAILURE;
    }
    ssize_t_status_t send_result = send_ipc_protocol_message(
            label,
            &master_ctx->oritlsf_pool,
            security->aes_key,
            security->mac_key,
            security->local_nonce,
            &security->local_ctr,
            worker_uds_fd,
            buffer,
            cmd_result.r_ipc_protocol_t
            );
    if (send_result.status != SUCCESS) {
        LOG_ERROR("%sFailed to sent master_worker_hello1_ack to %s %ld.", label, worker_name, index);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
        return FAILURE;
    } else {
        LOG_DEBUG("%sSent master_worker_hello1_ack to %s %ld.", label, worker_name, index);
    }
    security->hello1_ack_sent = true;
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    return SUCCESS;
}

static inline status_t master_worker_hello2_ack(const char *label, master_context_t *master_ctx, worker_type_t wot, int index, worker_security_t *security, const char *worker_name, int *worker_uds_fd, uint8_t encrypted_wot_index1[]) {
    if (!security || *worker_uds_fd == -1) {
        return FAILURE;
    }
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (session == NULL) {
        return FAILURE;
    }
    et_buffer_t *buffer = session->buffer;
    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_master_worker_hello2_ack(
            label,
            &master_ctx->oritlsf_pool,
            wot,
            index,
            encrypted_wot_index1
            );
    if (cmd_result.status != SUCCESS) {
        return FAILURE;
    }
    ssize_t_status_t send_result = send_ipc_protocol_message(
            label,
            &master_ctx->oritlsf_pool,
            security->aes_key,
            security->mac_key,
            security->local_nonce,
            &security->local_ctr,
            worker_uds_fd,
            buffer,
            cmd_result.r_ipc_protocol_t
            );
    if (send_result.status != SUCCESS) {
        LOG_ERROR("%sFailed to sent master_worker_hello2_ack to %s %ld.", label, worker_name, index);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
        return FAILURE;
    } else {
        LOG_DEBUG("%sSent master_worker_hello2_ack to %s %ld.", label, worker_name, index);
    }
    security->hello2_ack_sent = true;
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    return SUCCESS;
}

static inline status_t master_worker_udp_data(
        const char *label,
        master_context_t *master_ctx,
        worker_type_t wot,
        uint8_t index,
        uint8_t session_index,
        uint8_t orilink_protocol,
        uint8_t trycount,
        struct sockaddr_in6 *addr,
        orilink_raw_protocol_t *r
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
    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_udp_data(
            label,
            &master_ctx->oritlsf_pool,
            r->local_wot,
            r->local_index,
            session_index,
            orilink_protocol,
            trycount,
            addr,
            r->n,
            r->recv_buffer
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
            LOG_ERROR("%sFailed to sent udp_data to %s.", label, worker_name);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        } else {
            LOG_DEBUG("%sSent udp_data to %s.", label, worker_name);
        }
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    }
    return SUCCESS;
}

static inline status_t master_worker_udp_data_ack(
        const char *label,
        master_context_t *master_ctx,
        worker_type_t wot,
        uint8_t index,
        uint8_t session_index,
        uint8_t orilink_protocol,
        uint8_t trycount,
        status_t status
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
    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_udp_data_ack(
            label,
            &master_ctx->oritlsf_pool,
            wot,
            index,
            session_index,
            orilink_protocol,
            trycount,
            status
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
            LOG_ERROR("%sFailed to sent udp_data to %s.", label, worker_name);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        } else {
            LOG_DEBUG("%sSent udp_data to %s.", label, worker_name);
        }
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    }
    return SUCCESS;
}

static inline status_t relay_worker_master_worker_info(
        const char *label,
        master_context_t *master_ctx,
        worker_type_t wot,
        uint8_t index,
        worker_type_t src_wot,
        uint8_t src_index,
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
            0xff,
            wot,
            index,
            0xff,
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
            0xff,
            wot,
            index,
            0xff,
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

static inline status_t master_logic_idconn(
        const char *label,
        master_context_t *master_ctx,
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
    master_worker_session_t *session = get_master_worker_session(master_ctx, LOGIC, index);
    if (!session || !session->upp || session->upp->uds[0] == -1 ||
        !session->rekeying || !session->security || !session->buffer) {
        return FAILURE;
    }
    worker_rekeying_t *rekeying = session->rekeying;
    uds_pair_pid_t *upp = session->upp;
    et_buffer_t *buffer = session->buffer;
    worker_security_t *security = session->security;
    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_master_logic_idconn(
            label,
            &master_ctx->oritlsf_pool,
            LOGIC,
            index,
            operation_type,
            connection_type,
            id_connection,
            remote_addr,
            src_wot,
            src_index,
            src_session_index,
            rtt
            );
    if (cmd_result.status != SUCCESS) {
        return FAILURE;
    }
    if (rekeying->is_rekeying) {
        if (ipc_add_tail_protocol_queue(label, &master_ctx->oritlsf_pool, LOGIC, index, &upp->uds[0], buffer,
                cmd_result.r_ipc_protocol_t, &rekeying->rekeying_queue_head, &rekeying->rekeying_queue_tail) != SUCCESS) {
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
            LOG_ERROR("%sFailed to sent master_logic_idconn to LOGIC %u.", label, (unsigned)index);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        } else {
            LOG_DEBUG("%sSent master_logic_idconn to LOGIC %u.", label, (unsigned)index);
        }
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    }
    return SUCCESS;
}

static inline status_t master_worker_info_jabatan(const char *label, master_context_t *master_ctx, worker_type_t wot, uint8_t index, jabatan_t jabatan)
{
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (!session || !session->upp || session->upp->uds[0] == -1 ||
        !session->rekeying || !session->security || !session->buffer) {
        return FAILURE;
    }
    worker_rekeying_t *rekeying = session->rekeying;
    uds_pair_pid_t *upp = session->upp;
    et_buffer_t *buffer = session->buffer;
    worker_security_t *security = session->security;
    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_master_worker_info_jabatan(
            label, &master_ctx->oritlsf_pool, wot, index, jabatan);
    if (cmd_result.status != SUCCESS) {
        return FAILURE;
    }
    if (rekeying->is_rekeying) {
        if (ipc_add_tail_protocol_queue(label, &master_ctx->oritlsf_pool, wot, index, &upp->uds[0], buffer,
                cmd_result.r_ipc_protocol_t, &rekeying->rekeying_queue_head, &rekeying->rekeying_queue_tail) != SUCCESS) {
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        }
    } else {
        ssize_t_status_t send_result = send_ipc_protocol_message(label, &master_ctx->oritlsf_pool,
                security->aes_key, security->mac_key, security->local_nonce, &security->local_ctr,
                &upp->uds[0], buffer, cmd_result.r_ipc_protocol_t);
        if (send_result.status != SUCCESS) {
            LOG_ERROR("%sFailed to sent master_worker_info_jabatan to %s.", label, get_worker_name(wot));
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        } else {
            LOG_DEBUG("%sSent master_worker_info_jabatan to %s.", label, get_worker_name(wot));
        }
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    }
    return SUCCESS;
}

static inline status_t master_logic_listab(
        const char *label,
        master_context_t *master_ctx,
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
    master_worker_session_t *session = get_master_worker_session(master_ctx, LOGIC, index);
    if (!session || !session->upp || session->upp->uds[0] == -1 ||
        !session->rekeying || !session->security || !session->buffer) {
        return FAILURE;
    }
    worker_rekeying_t *rekeying = session->rekeying;
    uds_pair_pid_t *upp = session->upp;
    et_buffer_t *buffer = session->buffer;
    worker_security_t *security = session->security;
    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_master_logic_listab(
            label,
            &master_ctx->oritlsf_pool,
            LOGIC,
            index,
            operation_type,
            id_connection,
            remote_addr,
            try_count,
            rtt,
            retry_first_check,
            retry_kalman_initialized_count,
            retry_initial_value,
            retry_temp_ewma_value,
            retry_value_prediction,
            rtt_first_check,
            rtt_kalman_initialized_count,
            rtt_initial_value,
            rtt_temp_ewma_value,
            rtt_value_prediction,
            retry_samples_len,
            rtt_samples_len,
            retry_samples,
            rtt_samples
            );
    if (cmd_result.status != SUCCESS) {
        return FAILURE;
    }
    if (rekeying->is_rekeying) {
        if (ipc_add_tail_protocol_queue(label, &master_ctx->oritlsf_pool, LOGIC, index, &upp->uds[0], buffer,
                cmd_result.r_ipc_protocol_t, &rekeying->rekeying_queue_head, &rekeying->rekeying_queue_tail) != SUCCESS) {
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        }
    } else {
        ssize_t_status_t send_result = send_ipc_protocol_message(label, &master_ctx->oritlsf_pool,
                security->aes_key, security->mac_key, security->local_nonce, &security->local_ctr,
                &upp->uds[0], buffer, cmd_result.r_ipc_protocol_t);
        if (send_result.status != SUCCESS) {
            LOG_ERROR("%sFailed to sent master_logic_listab to LOGIC %u.", label, (unsigned)index);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        } else {
            LOG_DEBUG("%sSent master_logic_listab to LOGIC %u.", label, (unsigned)index);
        }
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    }
    return SUCCESS;
}

static inline status_t master_logic_timesync(
        const char *label,
        master_context_t *master_ctx,
        uint8_t index,
        uint8_t first_start,
        uint64_t next_timesync_deadline
        )
{
    master_worker_session_t *session = get_master_worker_session(master_ctx, LOGIC, index);
    if (!session || !session->upp || session->upp->uds[0] == -1 ||
        !session->rekeying || !session->security || !session->buffer) {
        return FAILURE;
    }
    worker_rekeying_t *rekeying = session->rekeying;
    uds_pair_pid_t *upp = session->upp;
    et_buffer_t *buffer = session->buffer;
    worker_security_t *security = session->security;
    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_master_logic_timesync(
            label,
            &master_ctx->oritlsf_pool,
            LOGIC,
            index,
            first_start,
            next_timesync_deadline
            );
    if (cmd_result.status != SUCCESS) {
        return FAILURE;
    }
    if (rekeying->is_rekeying) {
        if (ipc_add_tail_protocol_queue(label, &master_ctx->oritlsf_pool, LOGIC, index, &upp->uds[0], buffer,
                cmd_result.r_ipc_protocol_t, &rekeying->rekeying_queue_head, &rekeying->rekeying_queue_tail) != SUCCESS) {
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        }
    } else {
        ssize_t_status_t send_result = send_ipc_protocol_message(label, &master_ctx->oritlsf_pool,
                security->aes_key, security->mac_key, security->local_nonce, &security->local_ctr,
                &upp->uds[0], buffer, cmd_result.r_ipc_protocol_t);
        if (send_result.status != SUCCESS) {
            LOG_ERROR("%sFailed to sent master_logic_timesync to LOGIC %u.", label, (unsigned)index);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        } else {
            LOG_DEBUG("%sSent master_logic_timesync to LOGIC %u.", label, (unsigned)index);
        }
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    }
    return SUCCESS;
}

#endif
