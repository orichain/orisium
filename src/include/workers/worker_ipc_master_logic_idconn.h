#ifndef WORKERS_WORKER_IPC_MASTER_LOGIC_IDCONN_H
#define WORKERS_WORKER_IPC_MASTER_LOGIC_IDCONN_H

#include "ipc.h"
#include "orilink/ab_queue.h"
#include "workers/master_ipc_cmds.h"
#include "workers/worker_ab_connect.h"
#include "workers/workers.h"
#include <arpa/inet.h>

static inline status_t handle_worker_master_logic_idconn(worker_context_t *worker_ctx, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(worker_ctx->label, &worker_ctx->oritlsf_pool,
                                                                  worker_ctx->aes_key, worker_ctx->remote_nonce, &worker_ctx->remote_ctr,
                                                                  ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
                                                                  );
    if (deserialized_ircvdi.status != SUCCESS) {
        LOG_ERROR("%sFailed to deserialize IPC_MASTER_LOGIC_IDCONN.", worker_ctx->label);
        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return deserialized_ircvdi.status;
    }
    CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);

    ipc_protocol_t* received_protocol = deserialized_ircvdi.r_ipc_protocol_t;
    const ipc_master_logic_idconn_t *update = received_protocol->payload.ipc_master_logic_idconn;
    if (*worker_ctx->wot != LOGIC ||
        update->src_wot != COW || update->src_index >= MAX_COW_WORKERS ||
        update->src_session_index >= MAX_CONNECTION_PER_COW_WORKER) {
        LOG_ERROR("%sInvalid IPC_MASTER_LOGIC_IDCONN route.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE_IPYLD;
    }

    orilink_ab_queue_t *entry = orilink_find_ab_queue(worker_ctx->orilink_ab_queue_head, &update->remote_addr);
    if (!entry) {
        LOG_ERROR("%sIPC_MASTER_LOGIC_IDCONN untuk AB yang tidak ada di antrean.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE_NOTFOUND;
    }

    const uint64_t previous_id = entry->id_connection;
    if (update->operation_type == IOP_ADD) {
        entry->id_connection = update->id_connection;
        entry->cow_index = update->src_index;
        entry->cow_session_index = update->src_session_index;
        LOG_INFO("%sIDCONN ADD AB port %u id %llu dari COW %u/%u.", worker_ctx->label,
                (unsigned)ntohs(update->remote_addr.sin6_port),
                (unsigned long long)update->id_connection,
                (unsigned)update->src_index, (unsigned)update->src_session_index);
        if (entry->metrics->try_count > 0) {
            entry->metrics->try_count--;
            calculate_oricle_double(worker_ctx->label, &worker_ctx->oritlsf_pool, "[RETRY AB]",
                    entry->retry, (double)entry->metrics->try_count, ((double)MAX_RETRY_CNT * (double)2));
        }
    } else {
        LOG_INFO("%sIDCONN DELETE AB port %u id %llu dari COW %u/%u.", worker_ctx->label,
                (unsigned)ntohs(update->remote_addr.sin6_port),
                (unsigned long long)update->id_connection,
                (unsigned)update->src_index, (unsigned)update->src_session_index);
        entry->id_connection = UINT64_MAX;
        entry->cow_index = 0xff;
        entry->cow_session_index = 0xff;
    }
    if (update->rtt > 0.0 && update->rtt < 1e300) {
        entry->metrics->rtt = update->rtt;
        calculate_oricle_double(worker_ctx->label, &worker_ctx->oritlsf_pool, "[RTT AB]",
                entry->rtt, entry->metrics->rtt, ((double)MAX_RTT_SEC * (double)1e9 * (double)2));
    }
    if (entry->id_connection != previous_id) {
        status_t broadcast_status = SUCCESS;
        for (uint8_t dst_index = 0; dst_index < MAX_LOGIC_WORKERS; dst_index++) {
            if (dst_index == *worker_ctx->index) {
                continue;
            }
            if (worker_master_logic_logic_listab(
                worker_ctx,
                dst_index,
                LOP_EDIT,
                &entry->remote_addr,
                entry->metrics,
                entry->id_connection
            ) != SUCCESS)
            {
                broadcast_status = FAILURE;
            }
        }
        if (broadcast_status != SUCCESS) {
            LOG_ERROR("%sFailed to broadcast AB queue update to other LOGIC.", worker_ctx->label);
        } else {
            const ipc_logic_master_listab_t snapshot = {
                .session_index = 0xff,
                .operation_type = LOP_EDIT,
                .id_connection = entry->id_connection,
                .remote_addr = entry->remote_addr,
                .try_count = entry->metrics->try_count,
                .rtt = entry->metrics->rtt,
            };
            if (worker_master_logic_master_listab(worker_ctx, &snapshot) != SUCCESS) {
                LOG_ERROR("%sFailed to send LISTAB snapshot to master.", worker_ctx->label);
            }
        }
    }
    if (update->operation_type == IOP_ADD) {
        for (uint8_t step = 1; step <= 3; ++step) {
            LOG_INFO("%sSimulasi proses timesync %u/3 untuk AB port %u.", worker_ctx->label,
                    (unsigned)step, (unsigned)ntohs(entry->remote_addr.sin6_port));
        }
        LOG_INFO("%sDiskonek COW %u/%u dari AB port %u diminta setelah IDCONN ADD.", worker_ctx->label,
                (unsigned)update->src_index, (unsigned)update->src_session_index,
                (unsigned)ntohs(entry->remote_addr.sin6_port));
        if (worker_master_logic_cow_disconnect(
            worker_ctx,
            0xff,
            COW,
            0xff,
            0xff,
            0xff,
            CDCN_AB_TIMESYNC,
            entry->id_connection,
            &entry->remote_addr
        ) != SUCCESS)
        {
            LOG_ERROR("%sGagal meminta diskonek AB.", worker_ctx->label);
        }
    } else if (update->operation_type == IOP_DELETE_TIMEOUT) {
        orilink_ab_queue_t *next = entry->next ? entry->next : worker_ctx->orilink_ab_queue_head;
        if (next) {
            char ip_str[INET6_ADDRSTRLEN];
            if (inet_ntop(AF_INET6, &next->remote_addr.sin6_addr, ip_str, sizeof(ip_str))) {
                LOG_INFO("%sMeminta cow_connect lagi ke AB %s port %u.", worker_ctx->label, ip_str,
                        (unsigned)ntohs(next->remote_addr.sin6_port));
            }
            if (worker_ab_timesync_connect(worker_ctx, next) != SUCCESS) {
                LOG_ERROR("%sGagal meminta ulang koneksi AB.", worker_ctx->label);
            }
        }
    }
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}

#endif
