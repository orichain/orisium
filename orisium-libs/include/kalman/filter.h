#ifndef KALMAN_FILTER_H
#define KALMAN_FILTER_H

#include "oritlsf.h"
#include "types.h"
#include "utilities/numeric.h"
#include "utilities/timing.h"
#include <math.h>
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    float state_estimate;
    float value_velocity;
    float process_noise;
    float measurement_noise;
    float process_noise_vel;
    float estimated_error;
    float P_vel_vel;
    float P_pos_vel;
    uint64_t last_timestamp_ns;
    uint8_t is_initialized;
} kalman_t;

typedef struct {
    double state_estimate;
    double value_velocity;
    double process_noise;
    double measurement_noise;
    double process_noise_vel;
    double estimated_error;
    double P_vel_vel;
    double P_pos_vel;
    uint64_t last_timestamp_ns;
    uint8_t is_initialized;
} kalman_double_t;

typedef struct {
    long double state_estimate;
    long double value_velocity;
    long double process_noise;
    long double measurement_noise;
    long double process_noise_vel;
    long double estimated_error;
    long double P_vel_vel;
    long double P_pos_vel;
    uint64_t last_timestamp_ns;
    uint8_t is_initialized;
} kalman_long_double_t;

static inline void kalman_init(
        kalman_t *filter,
        float initial_process_noise,
        float initial_measurement_noise,
        float initial_estimated_error,
        float initial_value
        ) {
    filter->process_noise           = initial_process_noise;
    filter->measurement_noise       = initial_measurement_noise;
    filter->estimated_error         = initial_estimated_error;
    filter->state_estimate          = initial_value;
    filter->process_noise_vel       = initial_process_noise / 10.0f;
    filter->value_velocity          = 0.0f;
    filter->P_vel_vel               = initial_estimated_error;
    filter->P_pos_vel               = 0.0f;
    filter->last_timestamp_ns       = (uint64_t)0;
    filter->is_initialized          = false;
}

static inline void kalman_double_init(
        kalman_double_t *filter,
        double initial_process_noise,
        double initial_measurement_noise,
        double initial_estimated_error,
        double initial_value
        ) {
    filter->process_noise           = initial_process_noise;
    filter->measurement_noise       = initial_measurement_noise;
    filter->estimated_error         = initial_estimated_error;
    filter->state_estimate          = initial_value;
    filter->process_noise_vel       = initial_process_noise / 10.0;
    filter->value_velocity          = 0.0;
    filter->P_vel_vel               = initial_estimated_error;
    filter->P_pos_vel               = 0.0;
    filter->last_timestamp_ns       = (uint64_t)0;
    filter->is_initialized          = false;
}

static inline void kalman_long_double_init(
        kalman_long_double_t *filter,
        long double initial_process_noise,
        long double initial_measurement_noise,
        long double initial_estimated_error,
        long double initial_value
        ) {
    filter->process_noise           = initial_process_noise;
    filter->measurement_noise       = initial_measurement_noise;
    filter->estimated_error         = initial_estimated_error;
    filter->state_estimate          = initial_value;
    filter->process_noise_vel       = initial_process_noise / 10.0L;
    filter->value_velocity          = 0.0L;
    filter->P_vel_vel               = initial_estimated_error;
    filter->P_pos_vel               = 0.0L;
    filter->last_timestamp_ns       = (uint64_t)0;
    filter->is_initialized          = false;
}

static inline float kalman_filter(kalman_t *filter, float measurement, uint64_t current_timestamp_ns) {
    float delta_t = 0.0f;
    if (filter->last_timestamp_ns != (uint64_t)0) {
        delta_t = (float)(current_timestamp_ns - filter->last_timestamp_ns) / (float)1e9;
    }
    filter->last_timestamp_ns = current_timestamp_ns;
    if (delta_t < 1e-6f) {
        return filter->state_estimate;
    }
    float predicted_value = filter->state_estimate + filter->value_velocity * delta_t;
    float FP_pos_pos = filter->estimated_error + filter->P_pos_vel * delta_t;
    float FP_pos_vel = filter->P_pos_vel + filter->P_vel_vel * delta_t;
    float P_pos_pos_temp = FP_pos_pos + FP_pos_vel * delta_t;
    filter->P_pos_vel = FP_pos_vel;
    filter->estimated_error = P_pos_pos_temp + filter->process_noise;
    filter->P_vel_vel = filter->P_vel_vel + filter->process_noise_vel;
    float innovation = measurement - predicted_value;
    float innovation_covariance = filter->estimated_error + filter->measurement_noise;
    if (fabsf(innovation_covariance) < 1e-9f) {
        return predicted_value;
    }
    float kalman_gain_pos = filter->estimated_error / innovation_covariance;
    float kalman_gain_vel = filter->P_pos_vel / innovation_covariance;
    filter->state_estimate = predicted_value + kalman_gain_pos * innovation;
    filter->value_velocity = filter->value_velocity + kalman_gain_vel * innovation;
    filter->estimated_error -= kalman_gain_pos * filter->estimated_error;
    filter->P_pos_vel -= kalman_gain_pos * filter->P_pos_vel;
    filter->P_vel_vel -= kalman_gain_vel * filter->P_pos_vel;
    return filter->state_estimate;
}

static inline double kalman_double_filter(kalman_double_t *filter, double measurement, uint64_t current_timestamp_ns) {
    double delta_t = 0.0;
    if (filter->last_timestamp_ns != (uint64_t)0) {
        delta_t = (double)(current_timestamp_ns - filter->last_timestamp_ns) / (double)1e9;
    }
    filter->last_timestamp_ns = current_timestamp_ns;
    if (delta_t < 1e-6) {
        return filter->state_estimate;
    }
    double predicted_value = filter->state_estimate + filter->value_velocity * delta_t;
    double FP_pos_pos = filter->estimated_error + filter->P_pos_vel * delta_t;
    double FP_pos_vel = filter->P_pos_vel + filter->P_vel_vel * delta_t;
    double P_pos_pos_temp = FP_pos_pos + FP_pos_vel * delta_t;
    filter->P_pos_vel = FP_pos_vel;
    filter->estimated_error = P_pos_pos_temp + filter->process_noise;
    filter->P_vel_vel = filter->P_vel_vel + filter->process_noise_vel;
    double innovation = measurement - predicted_value;
    double innovation_covariance = filter->estimated_error + filter->measurement_noise;
    if (fabs(innovation_covariance) < 1e-9) {
        return predicted_value;
    }
    double kalman_gain_pos = filter->estimated_error / innovation_covariance;
    double kalman_gain_vel = filter->P_pos_vel / innovation_covariance;
    filter->state_estimate = predicted_value + kalman_gain_pos * innovation;
    filter->value_velocity = filter->value_velocity + kalman_gain_vel * innovation;
    filter->estimated_error -= kalman_gain_pos * filter->estimated_error;
    filter->P_pos_vel -= kalman_gain_pos * filter->P_pos_vel;
    filter->P_vel_vel -= kalman_gain_vel * filter->P_pos_vel;
    return filter->state_estimate;
}

static inline long double kalman_long_double_filter(kalman_long_double_t *filter, long double measurement, uint64_t current_timestamp_ns) {
    long double delta_t = 0.0L;
    if (filter->last_timestamp_ns != (uint64_t)0) {
        delta_t = (long double)(current_timestamp_ns - filter->last_timestamp_ns) / (long double)1e9;
    }
    filter->last_timestamp_ns = current_timestamp_ns;
    if (delta_t < 1e-6L) {
        return filter->state_estimate;
    }
    long double predicted_value = filter->state_estimate + filter->value_velocity * delta_t;
    long double FP_pos_pos = filter->estimated_error + filter->P_pos_vel * delta_t;
    long double FP_pos_vel = filter->P_pos_vel + filter->P_vel_vel * delta_t;
    long double P_pos_pos_temp = FP_pos_pos + FP_pos_vel * delta_t;
    filter->P_pos_vel = FP_pos_vel;
    filter->estimated_error = P_pos_pos_temp + filter->process_noise;
    filter->P_vel_vel = filter->P_vel_vel + filter->process_noise_vel;
    long double innovation = measurement - predicted_value;
    long double innovation_covariance = filter->estimated_error + filter->measurement_noise;
    if (fabsl(innovation_covariance) < 1e-9L) {
        return predicted_value;
    }
    long double kalman_gain_pos = filter->estimated_error / innovation_covariance;
    long double kalman_gain_vel = filter->P_pos_vel / innovation_covariance;
    filter->state_estimate = predicted_value + kalman_gain_pos * innovation;
    filter->value_velocity = filter->value_velocity + kalman_gain_vel * innovation;
    filter->estimated_error -= kalman_gain_pos * filter->estimated_error;
    filter->P_pos_vel -= kalman_gain_pos * filter->P_pos_vel;
    filter->P_vel_vel -= kalman_gain_vel * filter->P_pos_vel;
    return filter->state_estimate;
}

#endif
