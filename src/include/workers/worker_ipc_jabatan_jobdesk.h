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
                        uint8_t max_jobdesk = MAX_NOBODY_JOBDESK;
                        const char *jabatan_name = "NOBODY";
                        switch (worker_ctx->jabatan) {
                            case IRJEN: {
                                            max_jobdesk = MAX_IRJEN_JOBDESK;
                                            jabatan_name = "IRJEN";
                                            LOG_INFO("%sIRJEN jobdesk received from %s %d last_task_finished %u.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index, idatai->last_task_finished);
                                            break;
                                        }
                            case PRESIDEN: {
                                               max_jobdesk = MAX_PRESIDEN_JOBDESK;
                                               jabatan_name = "PRESIDEN";
                                               LOG_INFO("%sPRESIDEN jobdesk received from %s %d last_task_finished %u.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index, idatai->last_task_finished);
                                               break;
                                           }
                            case AB: {
                                         max_jobdesk = MAX_AB_JOBDESK;
                                         jabatan_name = "AB";
                                         LOG_INFO("%sAB jobdesk received from %s %d last_task_finished %u.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index, idatai->last_task_finished);
                                         break;
                                     }
                            case NOBODY: {
                                             max_jobdesk = MAX_NOBODY_JOBDESK;
                                             jabatan_name = "NOBODY";
                                             LOG_INFO("%sNOBODY jobdesk received from %s %d last_task_finished %u.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index, idatai->last_task_finished);
                                             break;
                                         }
                        }
                        uint8_t tasksaatini = idatai->last_task_finished + 1;
                        if (tasksaatini > max_jobdesk) {
                            tasksaatini = 1;
                        }
                        for (uint32_t i = 1; i <= 1000; i++) {
                            /* simulasi melakukan pekerjaan */
                        }
                        LOG_INFO("%s%s Jobdesk %u selesai.", worker_ctx->label, jabatan_name, tasksaatini);
                        if (!worker_ctx->shutdown_requested) {
                            if (worker_master_jabatan_jobdesk(worker_ctx, LOGIC, 0xff, tasksaatini) != SUCCESS) {
                                LOG_ERROR("%sWorker error. Initiating graceful shutdown...", worker_ctx->label);
                                worker_ctx->shutdown_requested = 1;
                                CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                                return FAILURE;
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
