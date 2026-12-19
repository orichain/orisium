#ifndef WORKERS_WORKER_IPC_LOGIC_LOGIC_LISTAB_H
#define WORKERS_WORKER_IPC_LOGIC_LOGIC_LISTAB_H

#include "ipc.h"
#include "orilink/ab_queue.h"
#include "workers/workers.h"

static inline status_t worker_apply_logic_logic_listab(worker_context_t *ctx, const ipc_logic_logic_listab_t *update) {
    orilink_ab_queue_t **head = &ctx->orilink_ab_queue_head;
    orilink_ab_queue_t **tail = &ctx->orilink_ab_queue_tail;
    orilink_ab_queue_t *entry = orilink_find_ab_queue(*head, &update->remote_addr);

    switch (update->operation_type) {
        case LOP_ADD:
            if (entry) return SUCCESS;
            if (orilink_add_tail_ab_queue(ctx->label, &ctx->oritlsf_pool, &update->remote_addr, head, tail) != SUCCESS) {
                return FAILURE;
            }
            entry = *tail;
            break;
        case LOP_EDIT:
            if (!entry) {
                LOG_ERROR("%sLISTAB edit targets an unknown AB endpoint.", ctx->label);
                return FAILURE_NOTFOUND;
            }
            break;
        case LOP_DELETE:
            if (entry) {
                orilink_unlink_ab_queue(head, tail, entry);
                orilink_free_ab_queue_node(&ctx->oritlsf_pool, entry);
            }
            return SUCCESS;
        default:
            return FAILURE_IPYLD;
    }
    entry->id_connection = update->id_connection;
    *entry->metrics = (node_metrics_t){
        .try_count = update->try_count,
        .rtt = update->rtt,
    };
    calculate_oricle_double(ctx->label, &ctx->oritlsf_pool, "[RETRY AB]",
            entry->retry, (double)update->try_count, ((double)MAX_RETRY_CNT * (double)2));
    if (update->rtt > 0.0 && update->rtt < 1e300) {
        calculate_oricle_double(ctx->label, &ctx->oritlsf_pool, "[RTT AB]",
                entry->rtt, entry->metrics->rtt, ((double)MAX_RTT_SEC * (double)1e9 * (double)2));
    }
    return SUCCESS;
}

static inline status_t handle_worker_workers_ipc_logic_logic_listab(worker_context_t *ctx, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized = ipc_deserialize(ctx->label, &ctx->oritlsf_pool,
            ctx->aes_key, ctx->remote_nonce, &ctx->remote_ctr,
            ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n);
    CLOSE_IPC_RAW_PROTOCOL(&ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    if (deserialized.status != SUCCESS) {
        LOG_ERROR("%sFailed to deserialize LISTAB.", ctx->label);
        return deserialized.status;
    }

    ipc_protocol_t *received = deserialized.r_ipc_protocol_t;
    const ipc_logic_logic_listab_t *update = received->payload.ipc_logic_logic_listab;
    if (*ctx->wot != LOGIC || update->src_wot != LOGIC || update->src_index >= MAX_LOGIC_WORKERS ||
        update->src_index == *ctx->index || update->dst_wot != LOGIC || update->dst_index != *ctx->index) {
        LOG_ERROR("%sInvalid LISTAB route.", ctx->label);
        CLOSE_IPC_PROTOCOL(&ctx->oritlsf_pool, &received);
        return FAILURE_IPYLD;
    }

    status_t status = SUCCESS;
    if (ctx->jabatan != AB) {
        status = worker_apply_logic_logic_listab(ctx, update);
        if (status == SUCCESS) {
            LOG_INFO("%sApplied LISTAB operation %u from LOGIC %u.", ctx->label,
                    (unsigned)update->operation_type, (unsigned)update->src_index);
        }
    }
    CLOSE_IPC_PROTOCOL(&ctx->oritlsf_pool, &received);
    return status;
}

#endif
