#ifndef WORKERS_WORKER_IPC_MASTER_LOGIC_LISTAB_H
#define WORKERS_WORKER_IPC_MASTER_LOGIC_LISTAB_H

#include "ipc.h"
#include "orilink/ab_queue.h"
#include "workers/workers.h"

static inline status_t handle_worker_master_logic_listab(worker_context_t *worker_ctx, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(worker_ctx->label, &worker_ctx->oritlsf_pool,
                                                                  worker_ctx->aes_key, worker_ctx->remote_nonce, &worker_ctx->remote_ctr,
                                                                  ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
                                                                  );
    if (deserialized_ircvdi.status != SUCCESS) {
        LOG_ERROR("%sFailed to deserialize IPC_MASTER_LOGIC_LISTAB.", worker_ctx->label);
        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return deserialized_ircvdi.status;
    }
    CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);

    ipc_protocol_t* received_protocol = deserialized_ircvdi.r_ipc_protocol_t;
    const ipc_master_logic_listab_t *update = received_protocol->payload.ipc_master_logic_listab;
    if (*worker_ctx->wot != LOGIC) {
        LOG_ERROR("%sInvalid IPC_MASTER_LOGIC_LISTAB route.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE_IPYLD;
    }

    orilink_ab_queue_t *entry = orilink_find_ab_queue(worker_ctx->orilink_ab_queue_head, &update->remote_addr);
    switch (update->operation_type) {
        case LOP_ADD:
        case LOP_EDIT:
            if (!entry) {
                if (update->operation_type == LOP_EDIT) {
                    LOG_ERROR("%sMASTER LISTAB edit targets an unknown AB endpoint.", worker_ctx->label);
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
            entry->retry->first_check = update->retry_first_check;
            entry->retry->kalman_initialized_count = update->retry_kalman_initialized_count;
            entry->retry->initial_value = update->retry_initial_value;
            entry->retry->temp_ewma_value = update->retry_temp_ewma_value;
            entry->retry->value_prediction = update->retry_value_prediction;
            entry->rtt->first_check = update->rtt_first_check;
            entry->rtt->kalman_initialized_count = update->rtt_kalman_initialized_count;
            entry->rtt->initial_value = update->rtt_initial_value;
            entry->rtt->temp_ewma_value = update->rtt_temp_ewma_value;
            entry->rtt->value_prediction = update->rtt_value_prediction;
            if (update->retry_samples_len > 0) {
                if (!entry->retry->kalman_calibration_samples) {
                    entry->retry->kalman_calibration_samples = oritlsf_calloc(__FILE__, __LINE__, &worker_ctx->oritlsf_pool, KALMAN_CALIBRATION_SAMPLES, sizeof(double));
                    if (!entry->retry->kalman_calibration_samples) {
                        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                        return FAILURE_NOMEM;
                    }
                }
                memcpy(entry->retry->kalman_calibration_samples, update->kalman_calibration_samples, (size_t)update->retry_samples_len * sizeof(double));
            }
            if (update->rtt_samples_len > 0) {
                if (!entry->rtt->kalman_calibration_samples) {
                    entry->rtt->kalman_calibration_samples = oritlsf_calloc(__FILE__, __LINE__, &worker_ctx->oritlsf_pool, KALMAN_CALIBRATION_SAMPLES, sizeof(double));
                    if (!entry->rtt->kalman_calibration_samples) {
                        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                        return FAILURE_NOMEM;
                    }
                }
                memcpy(entry->rtt->kalman_calibration_samples, ipc_master_logic_listab_rtt_samples_const(update), (size_t)update->rtt_samples_len * sizeof(double));
            }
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
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            return FAILURE_IPYLD;
    }
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}

#endif
