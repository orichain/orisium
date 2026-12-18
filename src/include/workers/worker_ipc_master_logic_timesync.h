#ifndef WORKERS_WORKER_IPC_MASTER_LOGIC_TIMESYNC_H
#define WORKERS_WORKER_IPC_MASTER_LOGIC_TIMESYNC_H

#include "ipc.h"
#include "workers/workers.h"

static inline status_t handle_worker_master_logic_timesync(worker_context_t *worker_ctx, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized = ipc_deserialize(worker_ctx->label, &worker_ctx->oritlsf_pool,
            worker_ctx->aes_key, worker_ctx->remote_nonce, &worker_ctx->remote_ctr,
            ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n);
    CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    if (deserialized.status != SUCCESS) {
        LOG_ERROR("%sFailed to deserialize IPC_MASTER_LOGIC_TIMESYNC.", worker_ctx->label);
        return deserialized.status;
    }
    ipc_protocol_t *received = deserialized.r_ipc_protocol_t;
    const ipc_master_logic_timesync_t *update = received->payload.ipc_master_logic_timesync;
    if (*worker_ctx->wot != LOGIC || !update) {
        LOG_ERROR("%sInvalid IPC_MASTER_LOGIC_TIMESYNC route.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received);
        return FAILURE_IPYLD;
    }
    if (worker_ctx->jabatan == AB) {
        worker_ctx->first_start = update->first_start;
        worker_ctx->next_timesync_deadline = update->next_timesync_deadline;
    }
    LOG_INFO("%sMASTER TIMESYNC received: first_start %u next_timesync_deadline %llu.", worker_ctx->label,
            (unsigned)update->first_start,
            (unsigned long long)update->next_timesync_deadline);
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received);
    return SUCCESS;
}

#endif
