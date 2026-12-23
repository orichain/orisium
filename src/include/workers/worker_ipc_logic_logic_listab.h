#ifndef WORKERS_WORKER_IPC_LOGIC_LOGIC_LISTAB_H
#define WORKERS_WORKER_IPC_LOGIC_LOGIC_LISTAB_H

#include "ipc.h"
#include "orilink/ab_queue.h"
#include "workers/workers.h"

static inline status_t handle_worker_workers_ipc_logic_logic_listab(worker_context_t *worker_ctx, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(worker_ctx->label, &worker_ctx->oritlsf_pool,
                                                                  worker_ctx->aes_key, worker_ctx->remote_nonce, &worker_ctx->remote_ctr,
                                                                  ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
                                                                  );
    if (deserialized_ircvdi.status != SUCCESS) {
        LOG_ERROR("%sFailed to deserialize LISTAB.", worker_ctx->label);
        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return deserialized_ircvdi.status;
    } else {
        LOG_DEBUG("%sipc_deserialize BERHASIL.", worker_ctx->label);
        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    }

    ipc_protocol_t* received_protocol = deserialized_ircvdi.r_ipc_protocol_t;
    const ipc_logic_logic_listab_t *update = received_protocol->payload.ipc_logic_logic_listab;
    if (update->dst_wot != LOGIC || update->dst_index != *worker_ctx->index) {
        LOG_ERROR("%sInvalid LISTAB route.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE_IPYLD;
    }
    if (worker_ctx->jabatan == AB) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return SUCCESS;
    }

    orilink_ab_queue_t *entry = orilink_find_ab_queue(worker_ctx->orilink_ab_queue_head, &update->remote_addr);
    switch (update->operation_type) {
        case LOP_ADD:
        case LOP_EDIT:
            if (entry && update->operation_type == LOP_ADD) {
                break;
            }
            if (!entry) {
                if (update->operation_type == LOP_EDIT) {
                    LOG_ERROR("%sLISTAB edit targets an unknown AB endpoint.", worker_ctx->label);
                    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                    return FAILURE_NOTFOUND;
                }
                if (orilink_add_tail_ab_queue(worker_ctx->label, &worker_ctx->oritlsf_pool, &update->remote_addr,
                            &worker_ctx->orilink_ab_queue_head, &worker_ctx->orilink_ab_queue_tail) != SUCCESS) {
                    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                    return FAILURE;
                }
                entry = worker_ctx->orilink_ab_queue_tail;
            }
            entry->id_connection = update->id_connection;
            *entry->metrics = (node_metrics_t){
                .try_count = update->try_count,
                .rtt = update->rtt,
            };
            calculate_oricle_double(worker_ctx->label, &worker_ctx->oritlsf_pool, "[RETRY AB]",
                    entry->retry, (double)update->try_count, ((double)MAX_RETRY_CNT * (double)2));
            if (update->rtt > 0.0 && update->rtt < 1e300) {
                calculate_oricle_double(worker_ctx->label, &worker_ctx->oritlsf_pool, "[RTT AB]",
                        entry->rtt, entry->metrics->rtt, ((double)MAX_RTT_SEC * (double)1e9 * (double)2));
            }
            break;
        case LOP_DELETE:
            if (entry) {
                orilink_unlink_ab_queue(&worker_ctx->orilink_ab_queue_head, &worker_ctx->orilink_ab_queue_tail, entry);
                orilink_free_ab_queue_node(&worker_ctx->oritlsf_pool, entry);
            }
            break;
        default:
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            return FAILURE_IPYLD;
    }
    LOG_INFO("%sApplied LISTAB operation %u from LOGIC %u.", worker_ctx->label,
            (unsigned)update->operation_type, (unsigned)update->src_index);
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}

#endif
