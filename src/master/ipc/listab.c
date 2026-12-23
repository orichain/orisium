#include "ipc.h"
#include "master/master.h"
#include "master/worker_ipc_cmds.h"
#include "orilink/ab_queue.h"

static status_t relay_logic_logic_listab(const char *label, master_context_t *master_ctx,
        const ipc_logic_logic_listab_t *update)
{
    uint8_t dst_index = update->dst_index;
    master_worker_session_t *session = get_master_worker_session(master_ctx, LOGIC, dst_index);
    if (!session || !session->upp || session->upp->uds[0] == -1 ||
        !session->rekeying || !session->security || !session->buffer) {
        return FAILURE;
    }

    ipc_protocol_t_status_t cmd_result = ipc_prepare_cmd_logic_logic_listab(
            label,
            &master_ctx->oritlsf_pool,
            LOGIC,
            dst_index,
            update->src_wot,
            update->src_index,
            update->src_session_index,
            update->dst_wot,
            update->dst_index,
            update->dst_session_index,
            update->operation_type,
            update->id_connection,
            &update->remote_addr,
            update->try_count,
            update->rtt
            );
    if (cmd_result.status != SUCCESS) {
        return FAILURE;
    }

    int *worker_uds_fd = &session->upp->uds[0];
    if (session->rekeying->is_rekeying) {
        if (ipc_add_tail_protocol_queue(label, &master_ctx->oritlsf_pool, LOGIC, dst_index,
                worker_uds_fd, session->buffer, cmd_result.r_ipc_protocol_t,
                &session->rekeying->rekeying_queue_head, &session->rekeying->rekeying_queue_tail) != SUCCESS) {
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        }
    } else {
        worker_security_t *security = session->security;
        ssize_t_status_t send_result = send_ipc_protocol_message(
                label,
                &master_ctx->oritlsf_pool,
                security->aes_key,
                security->mac_key,
                security->local_nonce,
                &security->local_ctr,
                worker_uds_fd,
                session->buffer,
                cmd_result.r_ipc_protocol_t
                );
        if (send_result.status != SUCCESS) {
            LOG_ERROR("%sFailed to sent relay_logic_logic_listab to LOGIC %u.", label, (unsigned)dst_index);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
            return FAILURE;
        } else {
            LOG_DEBUG("%sSent relay_logic_logic_listab to LOGIC %u.", label, (unsigned)dst_index);
        }
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd_result.r_ipc_protocol_t);
    }
    return SUCCESS;
}

status_t handle_worker_ipc_logic_logic_listab(const char *label, master_context_t *master_ctx, worker_type_t rcvd_wot, uint8_t rcvd_index, worker_security_t *security, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(label, &master_ctx->oritlsf_pool,
                                                                  security->aes_key, security->remote_nonce, &security->remote_ctr,
                                                                  ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
                                                                  );
    if (deserialized_ircvdi.status != SUCCESS) {
        LOG_ERROR("%sFailed to deserialize LISTAB.", label);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return deserialized_ircvdi.status;
    } else {
        LOG_DEBUG("%sipc_deserialize BERHASIL.", label);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    }

    ipc_protocol_t* received_protocol = deserialized_ircvdi.r_ipc_protocol_t;
    const ipc_logic_logic_listab_t *update = received_protocol->payload.ipc_logic_logic_listab;
    if (rcvd_wot != LOGIC || update->src_wot != LOGIC || update->src_index != rcvd_index ||
        update->dst_wot != LOGIC || update->dst_index >= MAX_LOGIC_WORKERS ||
        update->dst_index == rcvd_index) {
        LOG_ERROR("%sInvalid LISTAB broadcast route.", label);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE_IPYLD;
    }

    if (relay_logic_logic_listab(label, master_ctx, update) != SUCCESS) {
        LOG_ERROR("%sFailed to relay LISTAB to LOGIC %u. Initiating graceful shutdown...", label, (unsigned)update->dst_index);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        master_ctx->shutdown_requested = 1;
        master_workers_info(label, master_ctx, IT_SHUTDOWN);
        return FAILURE;
    }
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}

status_t handle_master_ipc_logic_master_listab(const char *label, master_context_t *master_ctx, worker_type_t rcvd_wot, uint8_t rcvd_index, worker_security_t *security, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(label, &master_ctx->oritlsf_pool,
                                                                  security->aes_key, security->remote_nonce, &security->remote_ctr,
                                                                  ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
                                                                  );
    if (deserialized_ircvdi.status != SUCCESS) {
        LOG_ERROR("%sFailed to deserialize IPC_LOGIC_MASTER_LISTAB.", label);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return deserialized_ircvdi.status;
    } else {
        LOG_DEBUG("%sipc_deserialize BERHASIL.", label);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    }

    ipc_protocol_t* received_protocol = deserialized_ircvdi.r_ipc_protocol_t;
    const ipc_logic_master_listab_t *update = received_protocol->payload.ipc_logic_master_listab;
    if (rcvd_wot != LOGIC || update->session_index != 0xff) {
        LOG_ERROR("%sInvalid LOGIC MASTER LISTAB route.", label);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE_IPYLD;
    }
    LOG_INFO("%sLISTAB snapshot received from LOGIC %u: operation %u AB port %u id %llu.",
            label, (unsigned)rcvd_index, (unsigned)update->operation_type,
            (unsigned)ntohs(update->remote_addr.sin6_port),
            (unsigned long long)update->id_connection);

    orilink_ab_queue_t *entry = orilink_find_ab_queue(master_ctx->orilink_ab_queue_head, &update->remote_addr);
    switch (update->operation_type) {
        case LOP_ADD:
        case LOP_EDIT:
            if (!entry) {
                if (update->operation_type == LOP_EDIT) {
                    LOG_ERROR("%sSnapshot edit targets an unknown AB endpoint.", label);
                    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                    return FAILURE_NOTFOUND;
                }
                if (orilink_add_tail_ab_queue(label, &master_ctx->oritlsf_pool, &update->remote_addr,
                            &master_ctx->orilink_ab_queue_head, &master_ctx->orilink_ab_queue_tail) != SUCCESS) {
                    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                    return FAILURE;
                }
                entry = master_ctx->orilink_ab_queue_tail;
            }
            entry->id_connection = update->id_connection;
            *entry->metrics = (node_metrics_t){
                .try_count = update->try_count,
                .rtt = update->rtt,
            };
            calculate_oricle_double(label, &master_ctx->oritlsf_pool, "[RETRY AB]",
                    entry->retry, (double)update->try_count, ((double)MAX_RETRY_CNT * (double)2));
            break;
        case LOP_DELETE:
            if (entry) {
                orilink_unlink_ab_queue(&master_ctx->orilink_ab_queue_head, &master_ctx->orilink_ab_queue_tail, entry);
                orilink_free_ab_queue_node(&master_ctx->oritlsf_pool, entry);
            }
            break;
        default:
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
            return FAILURE_IPYLD;
    }
    LOG_INFO("%sLISTAB snapshot applied from LOGIC %u: operation %u AB port %u.",
            label, (unsigned)rcvd_index, (unsigned)update->operation_type,
            (unsigned)ntohs(update->remote_addr.sin6_port));
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}
