#ifndef MASTER_MASTER_TIMER_H
#define MASTER_MASTER_TIMER_H

#include "master/master.h"
#include "master/worker_ipc_cmds.h"

static inline status_t arm_master_check_healthy_timer(const char *label, master_context_t *ctx) {
    return async_timer_arm_us(label, &ctx->master_async, &ctx->check_healthy_timer,
            (uint64_t)worker_check_healthy_us());
}

static inline status_t handle_master_timer_event(const char *label, master_context_t *ctx, int n) {
    status_t status = async_timer_consume(label, &ctx->master_async, &ctx->check_healthy_timer, n);
    if (status == SUCCESS_EAGNEWBLK) {
        return SUCCESS;
    }
    if (status != SUCCESS || arm_master_check_healthy_timer(label, ctx) != SUCCESS) {
        LOG_INFO("%sGagal menangani timer check-health. Initiating graceful shutdown...", label);
        ctx->shutdown_requested = 1;
        master_workers_info(label, ctx, IT_SHUTDOWN);
        return FAILURE;
    }

    ctx->hb_check_times++;
    if (ctx->hb_check_times >= REKEYING_HB_TIMES) {
        ctx->hb_check_times = (uint16_t)0;
        ctx->is_rekeying = true;
        ctx->all_workers_is_ready = false;
        return master_workers_info(label, ctx, IT_REKEYING);
    }
    return check_workers_healthy(label, ctx);
}

#endif
