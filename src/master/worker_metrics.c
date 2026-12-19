#include "master/master.h"
#include <stdint.h>

void initialize_metrics(const char *label, worker_metrics_t *metrics, double initial_delay_ms) {
    uint64_t_status_t rt = get_monotonic_time_ns(label);
    metrics->sum_hb_interval = (double)0;
    metrics->hb_interval = (double)0;
    metrics->count_ack = (double)0;
    metrics->last_ack = rt.r_uint64_t;
    metrics->last_checkhealthy = rt.r_uint64_t;
    metrics->last_task_started = rt.r_uint64_t;
    metrics->last_task_finished = rt.r_uint64_t;
    metrics->longest_task_time = 0ULL;
    //======================================================================
    if (initial_delay_ms > 0) {
        metrics->hb_interval = (double)WORKER_HEARTBEAT_INTERVAL + ((double)initial_delay_ms/1000.0);
        metrics->sum_hb_interval = metrics->hb_interval;
        metrics->count_ack = (double)0;
    }
}

status_t new_task_metrics(const char *label, master_context_t *master_ctx, worker_type_t wot, uint8_t index) {
    uint64_t_status_t rt = get_monotonic_time_ns(label);
    if (rt.status != SUCCESS) {
        return rt.status;
    }
    worker_metrics_t *metrics = NULL;
    uint16_t *task_count = NULL;
    if (wot == SIO) {
        metrics = master_ctx->sio_session[index].metrics;
        task_count = &master_ctx->sio_session[index].task_count;
    } else if (wot == LOGIC) {
        metrics = master_ctx->logic_session[index].metrics;
        task_count = &master_ctx->logic_session[index].task_count;
    } else if (wot == COW) {
        metrics = master_ctx->cow_session[index].metrics;
        task_count = &master_ctx->cow_session[index].task_count;
    } else if (wot == DBR) {
        metrics = master_ctx->dbr_session[index].metrics;
        task_count = &master_ctx->dbr_session[index].task_count;
    } else if (wot == DBW) {
        metrics = master_ctx->dbw_session[index].metrics;
        task_count = &master_ctx->dbw_session[index].task_count;
    }
    if (!task_count || !metrics) {
        return FAILURE;
    }
    *task_count += 1;
    metrics->last_task_started = rt.r_uint64_t;
    return SUCCESS;
}

status_t calculate_avgtt(const char *label, master_context_t *master_ctx, worker_type_t wot, uint8_t index) {
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (session == NULL) {
        return FAILURE;
    }
    const char *worker_name = get_worker_name(wot);
    uint64_t_status_t rt = get_monotonic_time_ns(label);
    if (rt.status != SUCCESS) {
        return rt.status;
    }
    worker_metrics_t *metrics = session->metrics;
    uint16_t *task_count = &session->task_count;
    oricle_long_double_t *oricle = session->avgtt;
    uint64_t MAX_CONNECTION_PER_WORKER;
    if (wot == SIO) {
        MAX_CONNECTION_PER_WORKER = MAX_CONNECTION_PER_SIO_WORKER;
    } else if (wot == COW) {
        MAX_CONNECTION_PER_WORKER = MAX_CONNECTION_PER_COW_WORKER;
    } else {
        MAX_CONNECTION_PER_WORKER = (uint64_t)1;
    }
    if (!task_count || !metrics || !oricle) {
        return FAILURE;
    }
    metrics->last_ack = rt.r_uint64_t;
    metrics->last_task_finished = rt.r_uint64_t;
    uint64_t task_time;
    if (metrics->last_task_started == 0 ||
            rt.r_uint64_t < metrics->last_task_started) {
        task_time = 0;
        LOG_WARN("%s%s Worker %d: Invalid last_task_started detected. Resetting task_time to 0.", label, worker_name, index);
    } else {
        task_time = rt.r_uint64_t - metrics->last_task_started;
    }
    if (metrics->longest_task_time < task_time) {
        metrics->longest_task_time = task_time;
    }
    uint64_t previous_task_count = *task_count;
    if (previous_task_count > 0) {
        *task_count -= 1;
    } else {
        LOG_WARN("%sTask count for %s worker %d is already zero. Possible logic error.",
                label, worker_name, index);
        *task_count = 0;
    }
    uint64_t current_task_count = *task_count;
    uint64_t previous_slot_kosong = MAX_CONNECTION_PER_WORKER - previous_task_count;
    uint64_t current_slot_kosong = MAX_CONNECTION_PER_WORKER - current_task_count;
    long double current_avgtt_measurement;
    if (current_slot_kosong > 0 && previous_slot_kosong > 0) {
        current_avgtt_measurement = ((oricle->value_prediction * previous_slot_kosong) + task_time) / (long double)current_slot_kosong;
    } else if (previous_slot_kosong == 0 && current_slot_kosong > 0) {
        current_avgtt_measurement = (long double)task_time;
    } else {
        current_avgtt_measurement = (long double)0;
    }
    int needed = snprintf(NULL, 0, "ORICLE => AVGTT %s-%d", worker_name, index);
    char desc[needed + 1];
    snprintf(desc, needed + 1, "ORICLE => AVGTT %s-%d", worker_name, index);
    calculate_oricle_long_double(label, &master_ctx->oritlsf_pool, desc, oricle, current_avgtt_measurement, (long double)0);
    return SUCCESS;
}
