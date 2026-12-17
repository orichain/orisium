#include "ipc.h"
#include "master/master.h"
#include "master/worker_ipc_cmds.h"

static status_t relay_logic_logic_listab(const char *label, master_context_t *master_ctx,
        uint8_t index, const ipc_logic_logic_listab_t *update)
{
    master_worker_session_t *session = get_master_worker_session(master_ctx, LOGIC, index);
    if (!session || !session->upp || session->upp->uds[0] == -1 ||
        !session->rekeying || !session->security || !session->buffer) return FAILURE;

    ipc_logic_logic_listab_t relay = *update;
    relay.dst_index = index;
    ipc_protocol_t_status_t cmd = ipc_prepare_cmd_logic_logic_listab(
            label, &master_ctx->oritlsf_pool, LOGIC, index, &relay);
    if (cmd.status != SUCCESS) return cmd.status;

    int *worker_uds_fd = &session->upp->uds[0];
    if (session->rekeying->is_rekeying) {
        status_t queued = ipc_add_tail_protocol_queue(label, &master_ctx->oritlsf_pool, LOGIC, index,
                worker_uds_fd, session->buffer, cmd.r_ipc_protocol_t,
                &session->rekeying->rekeying_queue_head, &session->rekeying->rekeying_queue_tail);
        if (queued != SUCCESS) CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd.r_ipc_protocol_t);
        return queued;
    }
    worker_security_t *security = session->security;
    ssize_t_status_t sent = send_ipc_protocol_message(label, &master_ctx->oritlsf_pool,
            security->aes_key, security->mac_key, security->local_nonce, &security->local_ctr,
            worker_uds_fd, session->buffer, cmd.r_ipc_protocol_t);
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd.r_ipc_protocol_t);
    return sent.status;
}

status_t handle_worker_ipc_logic_logic_listab(const char *label, master_context_t *master_ctx, worker_type_t rcvd_wot, uint8_t rcvd_index, worker_security_t *security, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized = ipc_deserialize(label, &master_ctx->oritlsf_pool,
            security->aes_key, security->remote_nonce, &security->remote_ctr,
            ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n);
    CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    if (deserialized.status != SUCCESS) {
        LOG_ERROR("%sFailed to deserialize LISTAB.", label);
        return deserialized.status;
    }

    ipc_protocol_t *received = deserialized.r_ipc_protocol_t;
    const ipc_logic_logic_listab_t *update = received->payload.ipc_logic_logic_listab;
    if (rcvd_wot != LOGIC || rcvd_index >= MAX_LOGIC_WORKERS || update->src_wot != LOGIC ||
        update->src_index != rcvd_index || update->dst_wot != LOGIC || update->dst_index != 0xff) {
        LOG_ERROR("%sInvalid LISTAB broadcast route.", label);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received);
        return FAILURE_IPYLD;
    }

    for (uint8_t index = 0; index < MAX_LOGIC_WORKERS; index++) {
        if (index == rcvd_index) continue;
        if (relay_logic_logic_listab(label, master_ctx, index, update) != SUCCESS) {
            LOG_ERROR("%sFailed to relay LISTAB to LOGIC %u. Initiating graceful shutdown...", label, (unsigned)index);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received);
            master_ctx->shutdown_requested = 1;
            master_workers_info(label, master_ctx, IT_SHUTDOWN);
            return FAILURE;
        }
    }
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received);
    return SUCCESS;
}
