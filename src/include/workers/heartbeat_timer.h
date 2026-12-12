#ifndef WORKERS_HEARTBEAT_TIMER_H
#define WORKERS_HEARTBEAT_TIMER_H

#include "workers/master_ipc_cmds.h"

static inline bool handle_worker_heartbeat_event(worker_context_t *ctx, int n) {
    if (!async_timer_matches(&ctx->async, &ctx->heartbeat_timer, n)) {
        return false;
    }

    status_t status = async_timer_consume(ctx->label, &ctx->async, &ctx->heartbeat_timer, n);
    if (status == SUCCESS_EAGNEWBLK) {
        return true;
    }
    if (status != SUCCESS) {
        ctx->shutdown_requested = 1;
        return true;
    }

    double delay_us = worker_hb_interval_with_jitter_us();
    if (async_timer_arm_us(ctx->label, &ctx->async, &ctx->heartbeat_timer, (uint64_t)delay_us) != SUCCESS) {
        ctx->shutdown_requested = 1;
        return true;
    }

    worker_master_heartbeat(ctx, delay_us / 1e3);
    return true;
}

#endif
