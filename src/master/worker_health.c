#include "master/master.h"

status_t calculate_healthy(const char* label, master_context_t *master_ctx, worker_type_t wot, uint8_t index) {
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
    oricle_double_t *oricle = session->healthy;
    bool *ishealthy = &session->ishealthy;
    if (!metrics || !oricle || !ishealthy) {
        return FAILURE;
    }
    uint64_t now_ns = rt.r_uint64_t;
    double actual_elapsed_sec = (double)(now_ns - metrics->last_checkhealthy) / 1e9;
    double ttl_delay_jitter = (metrics->sum_hb_interval - metrics->hb_interval) - ((double)WORKER_HEARTBEAT_INTERVAL * metrics->count_ack);
    double setup_elapsed_sec = (double)WORKER_HEARTBEAT_INTERVAL + ttl_delay_jitter;
    double setup_count_ack = setup_elapsed_sec / (double)WORKER_HEARTBEAT_INTERVAL;
    double comp_elapsed_sec = actual_elapsed_sec / setup_elapsed_sec;
    double expected_count_ack = setup_count_ack * comp_elapsed_sec;
    double current_health_measurement;
    if (expected_count_ack <= (double)0) {
        current_health_measurement = (double)100;
    } else {
        current_health_measurement = metrics->count_ack / expected_count_ack;
    }
    current_health_measurement *= (double)100;
    int needed = snprintf(NULL, 0, "ORICLE => HEALTHY %s-%d", worker_name, index);
    char desc[needed + 1];
    snprintf(desc, needed + 1, "ORICLE => HEALTHY %s-%d", worker_name, index);
#if defined(LONGINTV_TEST)
    calculate_oricle_doubleX(label, &master_ctx->oritlsf_pool, desc, oricle, current_health_measurement, (double)200);
#else
    calculate_oricle_double(label, &master_ctx->oritlsf_pool, desc, oricle, current_health_measurement, (double)200);
#endif
    *ishealthy = (oricle->value_prediction >= HEALTHY_THRESHOLD);
    metrics->last_checkhealthy = now_ns;
    metrics->count_ack = (double)0;
    metrics->sum_hb_interval = metrics->hb_interval;
    return SUCCESS;
}

status_t check_workers_healthy(const char *label, master_context_t *master_ctx) {
    for (uint8_t i = 0; i < MAX_SIO_WORKERS; ++i) {
        if (calculate_healthy(label, master_ctx, SIO, i) != SUCCESS) {
            return FAILURE;
        }
        master_worker_session_t *session = get_master_worker_session(master_ctx, SIO, i);
        if (session == NULL) {
            return FAILURE;
        }
        if (session->healthy->value_prediction < (double)10) {
            session->isactive = false;
            if (recreate_worker(label, master_ctx, SIO, i) != SUCCESS) {
                return FAILURE;
            }
        }
    }
    for (uint8_t i = 0; i < MAX_LOGIC_WORKERS; ++i) {
        if (calculate_healthy(label, master_ctx, LOGIC, i) != SUCCESS) {
            return FAILURE;
        }
        master_worker_session_t *session = get_master_worker_session(master_ctx, LOGIC, i);
        if (session == NULL) {
            return FAILURE;
        }
        if (session->healthy->value_prediction < (double)10) {
            session->isactive = false;
            if (recreate_worker(label, master_ctx, LOGIC, i) != SUCCESS) {
                return FAILURE;
            }
        }
    }
    for (uint8_t i = 0; i < MAX_COW_WORKERS; ++i) {
        if (calculate_healthy(label, master_ctx, COW, i) != SUCCESS) {
            return FAILURE;
        }
        master_worker_session_t *session = get_master_worker_session(master_ctx, COW, i);
        if (session == NULL) {
            return FAILURE;
        }
        if (session->healthy->value_prediction < (double)10) {
            session->isactive = false;
            if (recreate_worker(label, master_ctx, COW, i) != SUCCESS) {
                return FAILURE;
            }
        }
    }
    for (uint8_t i = 0; i < MAX_DBR_WORKERS; ++i) {
        if (calculate_healthy(label, master_ctx, DBR, i) != SUCCESS) {
            return FAILURE;
        }
        master_worker_session_t *session = get_master_worker_session(master_ctx, DBR, i);
        if (session == NULL) {
            return FAILURE;
        }
        if (session->healthy->value_prediction < (double)10) {
            session->isactive = false;
            if (recreate_worker(label, master_ctx, DBR, i) != SUCCESS) {
                return FAILURE;
            }
        }
    }
    for (uint8_t i = 0; i < MAX_DBW_WORKERS; ++i) {
        if (calculate_healthy(label, master_ctx, DBW, i) != SUCCESS) {
            return FAILURE;
        }
        master_worker_session_t *session = get_master_worker_session(master_ctx, DBW, i);
        if (session == NULL) {
            return FAILURE;
        }
        if (session->healthy->value_prediction < (double)10) {
            session->isactive = false;
            if (recreate_worker(label, master_ctx, DBW, i) != SUCCESS) {
                return FAILURE;
            }
        }
    }
    return SUCCESS;
}
