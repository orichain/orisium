#ifndef KALMAN_ORICLE_H
#define KALMAN_ORICLE_H

#include "kalman/filter.h"

typedef struct {
    uint8_t first_check;
    kalman_t kalman_filter;
    uint8_t kalman_initialized_count;
    float *kalman_calibration_samples;
    float initial_value;
    float temp_ewma_value;
    float value_prediction;
} oricle_t;

typedef struct {
    uint8_t first_check;
    kalman_double_t kalman_filter;
    uint8_t kalman_initialized_count;
    double *kalman_calibration_samples;
    double initial_value;
    double temp_ewma_value;
    double value_prediction;
} oricle_double_t;

typedef struct {
    uint8_t first_check;
    kalman_long_double_t kalman_filter;
    uint8_t kalman_initialized_count;
    long double *kalman_calibration_samples;
    long double initial_value;
    long double temp_ewma_value;
    long double value_prediction;
} oricle_long_double_t;

static inline void setup_oricle(oricle_t *o, float initial_value) {
    o->first_check = true;
    o->kalman_calibration_samples = NULL;
    o->kalman_initialized_count = 0;
    o->initial_value = initial_value;
    o->temp_ewma_value = initial_value;
    o->value_prediction = initial_value;
}

static inline void setup_oricle_double(oricle_double_t *o, double initial_value) {
    o->first_check = true;
    o->kalman_calibration_samples = NULL;
    o->kalman_initialized_count = 0;
    o->initial_value = initial_value;
    o->temp_ewma_value = initial_value;
    o->value_prediction = initial_value;
}

static inline void setup_oricle_long_double(oricle_long_double_t *o, long double initial_value) {
    o->first_check = true;
    o->kalman_calibration_samples = NULL;
    o->kalman_initialized_count = 0;
    o->initial_value = initial_value;
    o->temp_ewma_value = initial_value;
    o->value_prediction = initial_value;
}

static inline void cleanup_oricle(oritlsf_pool_t *pool, oricle_t *o) {
    oritlsf_free(pool, (void **)&o->kalman_calibration_samples);
}

static inline void cleanup_oricle_double(oritlsf_pool_t *pool, oricle_double_t *o) {
    oritlsf_free(pool, (void **)&o->kalman_calibration_samples);
}

static inline void cleanup_oricle_long_double(oritlsf_pool_t *pool, oricle_long_double_t *o) {
    oritlsf_free(pool, (void **)&o->kalman_calibration_samples);
}

static inline void calculate_oricle(const char *label, oritlsf_pool_t *pool, const char *desc, oricle_t *o, float value, float max_value) {
    uint64_t_status_t current_time = get_monotonic_time_ns(label);
    if (current_time.status != SUCCESS) {
        return;
    }
    if (o->first_check) {
        o->first_check = false;
        o->kalman_calibration_samples = (float *)oritlsf_calloc(__FILE__, __LINE__, pool, KALMAN_CALIBRATION_SAMPLES, sizeof(float));
        o->temp_ewma_value = o->initial_value;
        o->value_prediction = o->initial_value;
        o->kalman_filter.is_initialized = false;
        o->kalman_initialized_count = 0;
        LOG_DEBUG("%s[%s]First-time setup.", label, desc);
        if (o->initial_value != 0.0f) value = o->initial_value;
    }
    if (value < 0.0f) value = 0.0f;
    if (max_value != 0.0f) {
        if (value > max_value) value = max_value;
    }
    if (!o->kalman_filter.is_initialized) {
        if (o->kalman_initialized_count == 0) {
            o->temp_ewma_value = value;
            o->kalman_filter.last_timestamp_ns = current_time.r_uint64_t;
        }
        if (o->kalman_calibration_samples && o->kalman_initialized_count < KALMAN_CALIBRATION_SAMPLES) {
            o->kalman_calibration_samples[o->kalman_initialized_count] = value;
            o->kalman_initialized_count++;
            if (o->kalman_initialized_count > 1) {
                o->temp_ewma_value = KALMAN_ALPHA_EWMA * value + (1.0f - KALMAN_ALPHA_EWMA) * o->temp_ewma_value;
            }
            if (o->kalman_initialized_count == KALMAN_CALIBRATION_SAMPLES) {
                float avg_value = calculate_average(o->kalman_calibration_samples, KALMAN_CALIBRATION_SAMPLES);
                float var_value = calculate_variance(o->kalman_calibration_samples, KALMAN_CALIBRATION_SAMPLES, avg_value);
                oritlsf_free(pool, (void **)&o->kalman_calibration_samples);
                o->kalman_calibration_samples = NULL;
                if (var_value < 0.1f) var_value = 0.1f;
                float kalman_q_avg_task = 1.0f;
                float kalman_r_avg_task = var_value;
                float kalman_p0_avg_task = var_value * 2.0f;
                kalman_init(&o->kalman_filter, kalman_q_avg_task, kalman_r_avg_task, kalman_p0_avg_task, avg_value);
                o->kalman_filter.is_initialized = true;
                o->value_prediction = o->kalman_filter.state_estimate;
                LOG_DEBUG("%s[%s]Kalman Filter fully initialized. Avg: %.2f, Var: %.2f (Q:%.2f, R:%.2f, P0:%.2f)",
                        label, desc, avg_value, var_value, kalman_q_avg_task, kalman_r_avg_task, kalman_p0_avg_task);
            } else {
                o->value_prediction = o->temp_ewma_value;
                LOG_DEBUG("%s[%s]Calibrating... (%d/%d) -> Meas: %.2f -> EWMA: %.2f", label, desc, o->kalman_initialized_count, KALMAN_CALIBRATION_SAMPLES, value, o->temp_ewma_value);
            }
        }
        LOG_DEBUG("%s[%s]Meas: %.2f -> Est: %.2f", label, desc, value, o->value_prediction);
        return;
    }
    o->value_prediction = kalman_filter(&o->kalman_filter, value, current_time.r_uint64_t);
    if (o->value_prediction < 0.0f) o->value_prediction = 0.0f;
    if (max_value != 0.0f) {
        if (o->value_prediction > max_value) o->value_prediction = max_value;
    }
    LOG_DEBUG("%s[%s]Meas: %.2f -> Est: %.2f (Vel: %.2f)", label, desc, value, o->value_prediction, o->kalman_filter.value_velocity);
}

static inline void calculate_oricle_double(const char *label, oritlsf_pool_t *pool, const char *desc, oricle_double_t *o, double value, double max_value) {
    uint64_t_status_t current_time = get_monotonic_time_ns(label);
    if (current_time.status != SUCCESS) {
        return;
    }
    if (o->first_check) {
        o->first_check = false;
        o->kalman_calibration_samples = (double *)oritlsf_calloc(__FILE__, __LINE__, pool, KALMAN_CALIBRATION_SAMPLES, sizeof(double));
        o->temp_ewma_value = o->initial_value;
        o->value_prediction = o->initial_value;
        o->kalman_filter.is_initialized = false;
        o->kalman_initialized_count = 0;
        LOG_DEBUG("%s[%s]First-time setup.", label, desc);
        if (o->initial_value != 0.0) value = o->initial_value;
    }
    if (value < 0.0) value = 0.0;
    if (max_value != 0.0) {
        if (value > max_value) value = max_value;
    }
    if (desc && (strcmp(desc, "[RETRY AB]") == 0 || strcmp(desc, "[RTT AB]") == 0)) {
        LOG_INFO("%s[%s]Sampel: %.2f", label, desc, value);
    }
    if (!o->kalman_filter.is_initialized) {
        if (o->kalman_initialized_count == 0) {
            o->temp_ewma_value = value;
            o->kalman_filter.last_timestamp_ns = current_time.r_uint64_t;
        }
        if (o->kalman_calibration_samples && o->kalman_initialized_count < KALMAN_CALIBRATION_SAMPLES) {
            o->kalman_calibration_samples[o->kalman_initialized_count] = value;
            o->kalman_initialized_count++;
            if (o->kalman_initialized_count > 1) {
                o->temp_ewma_value = KALMAN_ALPHA_EWMA * value + (1.0 - KALMAN_ALPHA_EWMA) * o->temp_ewma_value;
            }
            if (o->kalman_initialized_count == KALMAN_CALIBRATION_SAMPLES) {
                double avg_value = calculate_double_average(o->kalman_calibration_samples, KALMAN_CALIBRATION_SAMPLES);
                double var_value = calculate_double_variance(o->kalman_calibration_samples, KALMAN_CALIBRATION_SAMPLES, avg_value);
                oritlsf_free(pool, (void **)&o->kalman_calibration_samples);
                o->kalman_calibration_samples = NULL;
                if (var_value < 0.1) var_value = 0.1;
                double kalman_q_avg_task = 1.0;
                double kalman_r_avg_task = var_value;
                double kalman_p0_avg_task = var_value * 2.0;
                kalman_double_init(&o->kalman_filter, kalman_q_avg_task, kalman_r_avg_task, kalman_p0_avg_task, avg_value);
                o->kalman_filter.is_initialized = true;
                o->value_prediction = o->kalman_filter.state_estimate;
                LOG_DEBUG("%s[%s]Kalman Filter fully initialized. Avg: %.2f, Var: %.2f (Q:%.2f, R:%.2f, P0:%.2f)",
                        label, desc, avg_value, var_value, kalman_q_avg_task, kalman_r_avg_task, kalman_p0_avg_task);
            } else {
                o->value_prediction = o->temp_ewma_value;
                LOG_DEBUG("%s[%s]Calibrating... (%d/%d) -> Meas: %.2f -> EWMA: %.2f", label, desc, o->kalman_initialized_count, KALMAN_CALIBRATION_SAMPLES, value, o->temp_ewma_value);
            }
        }
        LOG_DEBUG("%s[%s]Meas: %.2f -> Est: %.2f", label, desc, value, o->value_prediction);
        return;
    }
    o->value_prediction = kalman_double_filter(&o->kalman_filter, value, current_time.r_uint64_t);
    if (o->value_prediction < 0.0) o->value_prediction = 0.0;
    if (max_value != 0.0) {
        if (o->value_prediction > max_value) o->value_prediction = max_value;
    }
    LOG_DEBUG("%s[%s]Meas: %.2f -> Est: %.2f (Vel: %.2f)", label, desc, value, o->value_prediction, o->kalman_filter.value_velocity);
}

#if defined(LONGINTV_TEST)
static inline void calculate_oricle_doubleX(const char *label, oritlsf_pool_t *pool, const char *desc, oricle_double_t *o, double value, double max_value) {
    uint64_t_status_t current_time = get_monotonic_time_ns(label);
    if (current_time.status != SUCCESS) {
        return;
    }
    if (o->first_check) {
        o->first_check = false;
        o->kalman_calibration_samples = (double *)oritlsf_calloc(__FILE__, __LINE__, pool, KALMAN_CALIBRATION_SAMPLES, sizeof(double));
        o->temp_ewma_value = o->initial_value;
        o->value_prediction = o->initial_value;
        o->kalman_filter.is_initialized = false;
        o->kalman_initialized_count = 0;
        LOG_DEVEL_DEBUG("%s[%s]First-time setup.", label, desc);
        if (o->initial_value != 0.0) value = o->initial_value;
    }
    if (value < 0.0) value = 0.0;
    if (max_value != 0.0) {
        if (value > max_value) value = max_value;
    }
    if (!o->kalman_filter.is_initialized) {
        if (o->kalman_initialized_count == 0) {
            o->temp_ewma_value = value;
            o->kalman_filter.last_timestamp_ns = current_time.r_uint64_t;
        }
        if (o->kalman_calibration_samples && o->kalman_initialized_count < KALMAN_CALIBRATION_SAMPLES) {
            o->kalman_calibration_samples[o->kalman_initialized_count] = value;
            o->kalman_initialized_count++;
            if (o->kalman_initialized_count > 1) {
                o->temp_ewma_value = KALMAN_ALPHA_EWMA * value + (1.0 - KALMAN_ALPHA_EWMA) * o->temp_ewma_value;
            }
            if (o->kalman_initialized_count == KALMAN_CALIBRATION_SAMPLES) {
                double avg_value = calculate_double_average(o->kalman_calibration_samples, KALMAN_CALIBRATION_SAMPLES);
                double var_value = calculate_double_variance(o->kalman_calibration_samples, KALMAN_CALIBRATION_SAMPLES, avg_value);
                oritlsf_free(pool, (void **)&o->kalman_calibration_samples);
                o->kalman_calibration_samples = NULL;
                if (var_value < 0.1) var_value = 0.1;
                double kalman_q_avg_task = 1.0;
                double kalman_r_avg_task = var_value;
                double kalman_p0_avg_task = var_value * 2.0;
                kalman_double_init(&o->kalman_filter, kalman_q_avg_task, kalman_r_avg_task, kalman_p0_avg_task, avg_value);
                o->kalman_filter.is_initialized = true;
                o->value_prediction = o->kalman_filter.state_estimate;
                LOG_DEVEL_DEBUG("%s[%s]Kalman Filter fully initialized. Avg: %.2f, Var: %.2f (Q:%.2f, R:%.2f, P0:%.2f)",
                        label, desc, avg_value, var_value, kalman_q_avg_task, kalman_r_avg_task, kalman_p0_avg_task);
            } else {
                o->value_prediction = o->temp_ewma_value;
                LOG_DEVEL_DEBUG("%s[%s]Calibrating... (%d/%d) -> Meas: %.2f -> EWMA: %.2f", label, desc, o->kalman_initialized_count, KALMAN_CALIBRATION_SAMPLES, value, o->temp_ewma_value);
            }
        }
        LOG_DEVEL_DEBUG("%s[%s]Meas: %.2f -> Est: %.2f", label, desc, value, o->value_prediction);
        return;
    }
    o->value_prediction = kalman_double_filter(&o->kalman_filter, value, current_time.r_uint64_t);
    if (o->value_prediction < 0.0) o->value_prediction = 0.0;
    if (max_value != 0.0) {
        if (o->value_prediction > max_value) o->value_prediction = max_value;
    }
    LOG_DEVEL_DEBUG("%s[%s]Meas: %.2f -> Est: %.2f (Vel: %.2f)", label, desc, value, o->value_prediction, o->kalman_filter.value_velocity);
}
#endif

static inline void calculate_oricle_long_double(const char *label, oritlsf_pool_t *pool, const char *desc, oricle_long_double_t *o, long double value, long double max_value) {
    uint64_t_status_t current_time = get_monotonic_time_ns(label);
    if (current_time.status != SUCCESS) {
        return;
    }
    if (o->first_check) {
        o->first_check = false;
        o->kalman_calibration_samples = (long double *)oritlsf_calloc(__FILE__, __LINE__, pool, KALMAN_CALIBRATION_SAMPLES, sizeof(long double));
        o->temp_ewma_value = o->initial_value;
        o->value_prediction = o->initial_value;
        o->kalman_filter.is_initialized = false;
        o->kalman_initialized_count = 0;
        LOG_DEBUG("%s[%s]First-time setup.", label, desc);
        if (o->initial_value != 0.0L) value = o->initial_value;
    }
    if (value < 0.0L) value = 0.0L;
    if (max_value != 0.0L) {
        if (value > max_value) value = max_value;
    }
    if (!o->kalman_filter.is_initialized) {
        if (o->kalman_initialized_count == 0) {
            o->temp_ewma_value = value;
            o->kalman_filter.last_timestamp_ns = current_time.r_uint64_t;
        }
        if (o->kalman_calibration_samples && o->kalman_initialized_count < KALMAN_CALIBRATION_SAMPLES) {
            o->kalman_calibration_samples[o->kalman_initialized_count] = value;
            o->kalman_initialized_count++;
            if (o->kalman_initialized_count > 1) {
                o->temp_ewma_value = KALMAN_ALPHA_EWMA * value + (1.0L - KALMAN_ALPHA_EWMA) * o->temp_ewma_value;
            }
            if (o->kalman_initialized_count == KALMAN_CALIBRATION_SAMPLES) {
                long double avg_value = calculate_long_double_average(o->kalman_calibration_samples, KALMAN_CALIBRATION_SAMPLES);
                long double var_value = calculate_long_double_variance(o->kalman_calibration_samples, KALMAN_CALIBRATION_SAMPLES, avg_value);
                oritlsf_free(pool, (void **)&o->kalman_calibration_samples);
                o->kalman_calibration_samples = NULL;
                if (var_value < 0.1L) var_value = 0.1L;
                long double kalman_q_avg_task = 1.0L;
                long double kalman_r_avg_task = var_value;
                long double kalman_p0_avg_task = var_value * 2.0L;
                kalman_long_double_init(&o->kalman_filter, kalman_q_avg_task, kalman_r_avg_task, kalman_p0_avg_task, avg_value);
                o->kalman_filter.is_initialized = true;
                o->value_prediction = o->kalman_filter.state_estimate;
                LOG_DEBUG("%s[%s]Kalman Filter fully initialized. Avg: %.2Lf, Var: %.2Lf (Q:%.2Lf, R:%.2Lf, P0:%.2Lf)",
                        label, desc, avg_value, var_value, kalman_q_avg_task, kalman_r_avg_task, kalman_p0_avg_task);
            } else {
                o->value_prediction = o->temp_ewma_value;
                LOG_DEBUG("%s[%s]Calibrating... (%d/%d) -> Meas: %.2Lf -> EWMA: %.2Lf", label, desc, o->kalman_initialized_count, KALMAN_CALIBRATION_SAMPLES, value, o->temp_ewma_value);
            }
        }
        LOG_DEBUG("%s[%s]Meas: %.2Lf -> Est: %.2Lf", label, desc, value, o->value_prediction);
        return;
    }
    o->value_prediction = kalman_long_double_filter(&o->kalman_filter, value, current_time.r_uint64_t);
    if (o->value_prediction < 0.0L) o->value_prediction = 0.0L;
    if (max_value != 0.0L) {
        if (o->value_prediction > max_value) o->value_prediction = max_value;
    }
    LOG_DEBUG("%s[%s]Meas: %.2Lf -> Est: %.2Lf (Vel: %.2Lf)", label, desc, value, o->value_prediction, o->kalman_filter.value_velocity);
}

#endif
