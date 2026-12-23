#include "ipc.h"
#include "master/master.h"
#include "master/worker_ipc_relay.h"
#include "master/worker_ipc_cmds.h"
#include "types.h"

status_t handle_worker_ipc_data(const char *label, master_context_t *master_ctx, worker_type_t rcvd_wot, uint8_t rcvd_index, worker_security_t *security, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(label, &master_ctx->oritlsf_pool,
                                                                  security->aes_key, security->remote_nonce, &security->remote_ctr,
                                                                  (uint8_t*)ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
                                                                  );
    if (deserialized_ircvdi.status != SUCCESS) {
        LOG_ERROR("%sipc_deserialize gagal dengan status %d.", label, deserialized_ircvdi.status);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return deserialized_ircvdi.status;
    } else {
        LOG_DEBUG("%sipc_deserialize BERHASIL.", label);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    }
    ipc_protocol_t* received_protocol = deserialized_ircvdi.r_ipc_protocol_t;
    ipc_worker_worker_data_t *idatai = received_protocol->payload.ipc_worker_worker_data;
    if (calculate_avgtt(label, master_ctx, rcvd_wot, rcvd_index) != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    uint8_t worker_index = 0xff;
    if (idatai->dst_index == 0xff) {
        worker_index = select_best_worker(label, master_ctx, idatai->dst_wot);
    } else {
        worker_index = idatai->dst_index;
    }
    const char *worker_name = get_worker_name(idatai->dst_wot);
    if (worker_index == 0xff) {
        LOG_ERROR("%sFailed to select an %s worker for new task. Initiating graceful shutdown...", label, worker_name);
        master_ctx->shutdown_requested = 1;
        master_workers_info(label, master_ctx, IT_SHUTDOWN);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    if (new_task_metrics(label, master_ctx, idatai->dst_wot, worker_index) != SUCCESS) {
        LOG_ERROR("%sFailed to input new task in %s %d metrics. Initiating graceful shutdown...", label, worker_name, worker_index);
        master_ctx->shutdown_requested = 1;
        master_workers_info(label, master_ctx, IT_SHUTDOWN);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    if (relay_worker_master_worker_data(
        label,
        master_ctx,
        idatai->dst_wot,
        worker_index,
        idatai->src_wot,
        idatai->src_index,
        idatai->src_session_index,
        idatai->dst_session_index,
        idatai->datatype,
        idatai->len,
        idatai->data
    ) != SUCCESS
    )
    {
        LOG_ERROR("%sFailed to relaying worker data to %s %d. Initiating graceful shutdown...", label, worker_name, worker_index);
        master_ctx->shutdown_requested = 1;
        master_workers_info(label, master_ctx, IT_SHUTDOWN);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}
