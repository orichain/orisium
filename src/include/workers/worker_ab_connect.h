#ifndef WORKERS_WORKER_AB_CONNECT_H
#define WORKERS_WORKER_AB_CONNECT_H

#include "orilink/ab_queue.h"
#include "workers/master_ipc_cmds.h"
#include "workers/workers.h"

static inline status_t worker_ab_timesync_connect(worker_context_t *ctx, orilink_ab_queue_t *entry) {
    status_t connect_result = worker_master_logic_cow_connect(
            ctx,
            0xff,
            COW,
            0xff,
            0xff,
            0xff,
            CCN_AB_TIMESYNC,
            UINT64_MAX,
            &entry->remote_addr
            );
    if (connect_result != SUCCESS) {
        return connect_result;
    }
    entry->metrics->try_count++;
    calculate_oricle_double(ctx->label, &ctx->oritlsf_pool, "[RETRY AB]",
            entry->retry, (double)entry->metrics->try_count, ((double)MAX_RETRY_CNT * (double)2));
    status_t broadcast_status = SUCCESS;
    for (uint8_t dst_index = 0; dst_index < MAX_LOGIC_WORKERS; dst_index++) {
        if (dst_index == *ctx->index) {
            continue;
        }
        if (worker_master_logic_logic_listab(
            ctx,
            0xff,
            LOGIC,
            dst_index,
            0xff,
            LOP_EDIT,
            entry->id_connection,
            &entry->remote_addr,
            entry->metrics->try_count,
            entry->metrics->rtt
        ) != SUCCESS)
        {
            broadcast_status = FAILURE;
        }
    }
    if (broadcast_status != SUCCESS) {
        LOG_ERROR("%sGagal menyiarkan try_count AB.", ctx->label);
        return FAILURE;
    }
    if (worker_master_logic_master_listab(
        ctx,
        0xff,
        LOP_EDIT,
        entry->id_connection,
        &entry->remote_addr,
        entry->metrics->try_count,
        entry->metrics->rtt
    ) != SUCCESS) {
        LOG_ERROR("%sFailed to send LISTAB snapshot to master.", ctx->label);
    }
    return SUCCESS;
}

#endif
