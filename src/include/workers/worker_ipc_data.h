#ifndef WORKERS_WORKER_IPC_DATA_H
#define WORKERS_WORKER_IPC_DATA_H

#include "ipc.h"
#include "node.h"
#include "types.h"
#include "workers/master_ipc_cmds.h"
#include "workers/workers.h"

static inline status_t handle_worker_workers_ipc_data(worker_context_t *worker_ctx, ipc_raw_protocol_t_status_t *ircvdi) {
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
    ipc_worker_worker_data_t *idatai = received_protocol->payload.ipc_worker_worker_data;
    switch (*worker_ctx->wot) {
        case LOGIC: {
                        if (idatai->len != NODEKEYS_KEYS_DATA_SIZE) {
                            LOG_ERROR("%sNodekeys data len %u tidak valid.", worker_ctx->label, idatai->len);
                            worker_ctx->shutdown_requested = 1;
                            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                            return FAILURE;
                        }
                        nodekeys_t *keys = (nodekeys_t *)oritlsf_calloc(__FILE__, __LINE__, &worker_ctx->oritlsf_pool, 1, sizeof(nodekeys_t));
                        if (!keys) {
                            LOG_ERROR("%sFailed to allocate nodekeys_t. %s", worker_ctx->label, strerror(errno));
                            worker_ctx->shutdown_requested = 1;
                            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                            return FAILURE;
                        }
                        uint8_t zero_key[NODEKEYS_KEYS_KEY_SIZE];
                        memset(zero_key, 0, sizeof(zero_key));
                        if (nodekeys_deserialize(worker_ctx->label, zero_key, sizeof(zero_key), idatai->data, idatai->len, keys) != SUCCESS) {
                            LOG_ERROR("%sFailed to deserialize nodekeys data from %s %d.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index);
                            oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&keys);
                            worker_ctx->shutdown_requested = 1;
                            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                            return FAILURE;
                        }
                        LOG_INFO("%sNodekeys received from %s %d.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index);
                        memset(keys->sgn_privatekey, 0, SIGN_PRIVATEKEY_BYTES);
                        memset(keys->kem_privatekey, 0, KEM_PRIVATEKEY_BYTES);
                        oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&keys);
                        if (worker_master_worker_info(worker_ctx, DBR, 0xff, IT_READERA) != SUCCESS) {
                            LOG_ERROR("%sWorker error. Initiating graceful shutdown...", worker_ctx->label);
                            worker_ctx->shutdown_requested = 1;
                            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                            return FAILURE;
                        }
                        break;
                    }
        default:
                        LOG_ERROR("%sUnknown Worker Data Receiver %s. Ignoring.", worker_ctx->label, get_worker_name(*worker_ctx->wot));
                        break;
    }
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}

#endif
