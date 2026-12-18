#ifndef WORKERS_WORKER_IPC_MASTER_LOGIC_LISTAB_H
#define WORKERS_WORKER_IPC_MASTER_LOGIC_LISTAB_H

#include "ipc.h"
#include "orilink/ab_queue.h"
#include "workers/workers.h"

static inline status_t handle_worker_master_logic_listab(worker_context_t *worker_ctx, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized = ipc_deserialize(worker_ctx->label, &worker_ctx->oritlsf_pool,
            worker_ctx->aes_key, worker_ctx->remote_nonce, &worker_ctx->remote_ctr,
            ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n);
    CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    if (deserialized.status != SUCCESS) {
        LOG_ERROR("%sFailed to deserialize IPC_MASTER_LOGIC_LISTAB.", worker_ctx->label);
        return deserialized.status;
    }
    ipc_protocol_t *received = deserialized.r_ipc_protocol_t;
    const ipc_master_logic_listab_t *update = received->payload.ipc_master_logic_listab;
    if (*worker_ctx->wot != LOGIC || !update) {
        LOG_ERROR("%sInvalid IPC_MASTER_LOGIC_LISTAB route.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received);
        return FAILURE_IPYLD;
    }

    orilink_ab_queue_t *entry = orilink_find_ab_queue(worker_ctx->orilink_ab_queue_head, &update->remote_addr);
    switch (update->operation_type) {
        case LOP_ADD:
        case LOP_EDIT:
            if (!entry) {
                if (update->operation_type == LOP_EDIT) {
                    LOG_ERROR("%sMASTER LISTAB edit targets an unknown AB endpoint.", worker_ctx->label);
                    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received);
                    return FAILURE_NOTFOUND;
                }
                if (orilink_add_tail_ab_queue(worker_ctx->label, &worker_ctx->oritlsf_pool, &update->remote_addr,
                            &worker_ctx->orilink_ab_queue_head, &worker_ctx->orilink_ab_queue_tail) != SUCCESS) {
                    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received);
                    return FAILURE;
                }
                entry = worker_ctx->orilink_ab_queue_tail;
            }
            entry->id_connection = update->id_connection;
            *entry->metrics = (node_metrics_t){
                .hb_interval = update->hb_interval,
                .sum_hb_interval = update->sum_hb_interval,
                .count_ack = update->count_ack,
                .last_ack = update->last_ack,
                .last_checkhealthy = update->last_checkhealthy,
                .last_task_started = update->last_task_started,
                .last_task_finished = update->last_task_finished,
                .longest_task_time = update->longest_task_time,
            };
            LOG_INFO("%sMASTER LISTAB AB port %u id %llu.", worker_ctx->label,
                    (unsigned)ntohs(update->remote_addr.sin6_port),
                    (unsigned long long)update->id_connection);
            break;
        case LOP_DELETE:
            if (entry) {
                orilink_unlink_ab_queue(&worker_ctx->orilink_ab_queue_head, &worker_ctx->orilink_ab_queue_tail, entry);
                orilink_free_ab_queue_node(&worker_ctx->oritlsf_pool, entry);
            }
            LOG_INFO("%sMASTER LISTAB DELETE AB port %u.", worker_ctx->label,
                    (unsigned)ntohs(update->remote_addr.sin6_port));
            break;
        default:
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received);
            return FAILURE_IPYLD;
    }
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received);
    return SUCCESS;
}

#endif
