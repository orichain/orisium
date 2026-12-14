#ifndef WORKERS_WORKER_IPC_JABATAN_JOBDESK_H
#define WORKERS_WORKER_IPC_JABATAN_JOBDESK_H

#include "ipc.h"
#include "types.h"
#include "workers/workers.h"

static inline status_t handle_worker_workers_ipc_jabatan_jobdesk(worker_context_t *worker_ctx, ipc_raw_protocol_t_status_t *ircvdi) {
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
    ipc_jabatan_jobdesk_t *idatai = received_protocol->payload.ipc_jabatan_jobdesk;
    switch (*worker_ctx->wot) {
        case LOGIC: {
                        switch (worker_ctx->jabatan) {
                            case IRJEN: {
                                            LOG_INFO("%sIRJEN jobdesk received from %s %d last_task_finished %u.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index, idatai->last_task_finished);
                                            break;
                                        }
                            case PRESIDEN: {
                                               LOG_INFO("%sPRESIDEN jobdesk received from %s %d last_task_finished %u.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index, idatai->last_task_finished);
                                               break;
                                           }
                            case AB: {
                                         LOG_INFO("%sAB jobdesk received from %s %d last_task_finished %u.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index, idatai->last_task_finished);
                                         break;
                                     }
                            case NOBODY: {
                                             LOG_INFO("%sNOBODY jobdesk received from %s %d last_task_finished %u.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index, idatai->last_task_finished);
                                             break;
                                         }
                        }
                        break;
                    }
        default: {
                     LOG_ERROR("%sUnknown Logic Task Receiver %s. Ignoring.", worker_ctx->label, get_worker_name(*worker_ctx->wot));
                     break;
                 }
    }
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}

#endif
