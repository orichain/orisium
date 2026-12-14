#ifndef WORKERS_WORKER_IPC_LOGIC_LOGIC_TIMESYNC_H
#define WORKERS_WORKER_IPC_LOGIC_LOGIC_TIMESYNC_H

#include "ipc.h"
#include "types.h"
#include "workers/workers.h"

static inline status_t handle_worker_workers_ipc_logic_logic_timesync(worker_context_t *worker_ctx, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(worker_ctx->label, &worker_ctx->oritlsf_pool,
            worker_ctx->aes_key, worker_ctx->remote_nonce, &worker_ctx->remote_ctr,
            (uint8_t*)ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
            );
    if (deserialized_ircvdi.status != SUCCESS) {
        LOG_ERROR("%sipc_deserialize gagal dengan status %d.", worker_ctx->label, deserialized_ircvdi.status);
        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return FAILURE;
    } else {
        LOG_DEBUG("%sipc_deserialize BERHASIL.", worker_ctx->label);
        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    }
    ipc_protocol_t* received_protocol = deserialized_ircvdi.r_ipc_protocol_t;
    ipc_logic_logic_timesync_t *idatai = received_protocol->payload.ipc_logic_logic_timesync;
    switch (*worker_ctx->wot) {
        case LOGIC: {
                        worker_ctx->first_start = idatai->first_start;
                        worker_ctx->next_timesync_deadline = idatai->next_timesync_deadline;
                        LOG_INFO("%sLogic logic timesync received from %s %d first_start %u next_timesync_deadline %llu.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index, idatai->first_start, (unsigned long long)idatai->next_timesync_deadline);
                        break;
                    }
        default: {
                     LOG_ERROR("%sUnknown Logic Logic Timesync Receiver %s. Ignoring.", worker_ctx->label, get_worker_name(*worker_ctx->wot));
                     break;
                 }
    }
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}

#endif
