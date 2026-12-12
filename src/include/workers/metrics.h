#ifndef WORKERS_METRICS_H
#define WORKERS_METRICS_H

#include "workers/context.h"

static inline void initialize_node_metrics(const char *label, node_metrics_t* metrics) {
    uint64_t_status_t rt = get_monotonic_time_ns(label);
    metrics->sum_hb_interval = (double)0;
    metrics->hb_interval = (double)0;
    metrics->count_ack = (double)0;
    metrics->last_ack = rt.r_uint64_t;
    metrics->last_checkhealthy = rt.r_uint64_t;
    metrics->last_task_started = rt.r_uint64_t;
    metrics->last_task_finished = rt.r_uint64_t;
    metrics->longest_task_time = 0ULL;
    metrics->hb_interval = (double)NODE_HEARTBEAT_INTERVAL;
    metrics->sum_hb_interval = metrics->hb_interval;
    metrics->count_ack = (double)0;
}

static inline void calculate_retry(worker_context_t *ctx, void *void_session, worker_type_t wot, double try_count) {
    switch (wot) {
        case COW: {
                      cow_c_session_t *session = (cow_c_session_t *)void_session;
                      int needed = snprintf(NULL, 0, "[RETRY %d]: ", session->identity->local_session_index);
                      char desc[needed+1];
                      snprintf(desc, needed + 1, "[RETRY %d]: ", session->identity->local_session_index);
                      calculate_oricle_double(ctx->label, &ctx->oritlsf_pool, desc, session->retry, try_count, ((double)MAX_RETRY_CNT * (double)2));
                      //printf("%s%s Value Prediction: %f\n", ctx->label, desc, session->retry.value_prediction);
                      break;
                  }
        case SIO: {
                      sio_c_session_t *session = (sio_c_session_t *)void_session;
                      int needed = snprintf(NULL, 0, "[RETRY %d]: ", session->identity->local_session_index);
                      char desc[needed+1];
                      snprintf(desc, needed + 1, "[RETRY %d]: ", session->identity->local_session_index);
                      calculate_oricle_double(ctx->label, &ctx->oritlsf_pool, desc, session->retry, try_count, ((double)MAX_RETRY_CNT * (double)2));
                      //printf("%s%s Value Prediction: %f\n", ctx->label, desc, session->retry.value_prediction);
                      break;
                  }
        default:
                  return;
    }
}

static inline void calculate_rtt(worker_context_t *ctx, void *void_session, worker_type_t wot, double rtt_value) {
    switch (wot) {
        case COW: {
                      cow_c_session_t *session = (cow_c_session_t *)void_session;
                      int needed = snprintf(NULL, 0, "[RTT %d]: ", session->identity->local_session_index);
                      char desc[needed + 1];
                      snprintf(desc, needed + 1, "[RTT %d]: ", session->identity->local_session_index);
                      calculate_oricle_double(ctx->label, &ctx->oritlsf_pool, desc, session->rtt, rtt_value, ((double)MAX_RTT_SEC * (double)1e9 * (double)2));
                      //printf("%s%s Value Prediction: %f\n", ctx->label, desc, session->rtt.value_prediction);
                      break;
                  }
        case SIO: {
                      sio_c_session_t *session = (sio_c_session_t *)void_session;
                      int needed = snprintf(NULL, 0, "[RTT %d]: ", session->identity->local_session_index);
                      char desc[needed + 1];
                      snprintf(desc, needed + 1, "[RTT %d]: ", session->identity->local_session_index);
                      calculate_oricle_double(ctx->label, &ctx->oritlsf_pool, desc, session->rtt, rtt_value, ((double)MAX_RTT_SEC * (double)1e9 * (double)2));
                      //printf("%s%s Value Prediction: %f\n", ctx->label, desc, session->rtt.value_prediction);
                      break;
                  }
        default:
                  return;
    }
}

#endif
