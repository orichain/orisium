#ifndef UTILITIES_TIMING_H
#define UTILITIES_TIMING_H

#include "constants.h"
#include "log.h"
#include "types.h"
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__linux__)
#include <sys/random.h>
#endif

static inline void get_time_str(char *buf, size_t len) {
    time_t t = time(NULL);
    struct tm tm_info;
    localtime_r(&t, &tm_info);
    strftime(buf, len, "%Y-%m-%d %H:%M:%S", &tm_info);
}

static inline double add_jitter(double value) {
    uint64_t r;
#if defined(__linux__)
    getrandom(&r, sizeof(r), 0);
#else
    arc4random_buf(&r, sizeof(r));
#endif
    double jitter_amount = (((double)r * 0x1p-64) / RAND_MAX_DOUBLE * JITTER_PERCENTAGE * 2) - JITTER_PERCENTAGE;
    value *= (1.0 + jitter_amount);
    return value;
}

static inline double retry_interval_with_jitter_us(double retry_value_prediction) {
    double retry_interval = retry_value_prediction;
    retry_interval = pow((double)2, retry_interval);
    if (retry_interval < (double)MIN_RETRY_SEC) retry_interval = (double)MIN_RETRY_SEC;
    retry_interval *= (double)1e6;
    retry_interval = add_jitter(retry_interval);
    if (retry_interval < (double)MIN_GAP_US) {
        retry_interval = (double)MIN_GAP_US;
    }
    return retry_interval;
}

static inline double retry_interval_us(double retry_value_prediction) {
    double retry_interval = retry_value_prediction;
    retry_interval = pow((double)2, retry_interval);
    if (retry_interval < (double)MIN_RETRY_SEC) retry_interval = (double)MIN_RETRY_SEC;
    retry_interval *= (double)1e6;
    if (retry_interval < (double)MIN_GAP_US) {
        retry_interval = (double)MIN_GAP_US;
    }
    return retry_interval;
}

static inline double node_hb_interval_with_jitter_us(double rtt_value_prediction, double retry_value_prediction) {
    double hb_interval = (double)NODE_HEARTBEAT_INTERVAL * pow((double)2, retry_value_prediction);
    hb_interval *= (double)1e6;
    hb_interval = add_jitter(hb_interval);
    hb_interval += rtt_value_prediction / (double)1e3;
    if (hb_interval < (double)MIN_GAP_US) {
        hb_interval = (double)MIN_GAP_US;
    }
    return hb_interval;
}

static inline double worker_hb_interval_with_jitter_us() {
    double hb_interval = (double)WORKER_HEARTBEAT_INTERVAL;
    hb_interval *= (double)1e6;
    hb_interval = add_jitter(hb_interval);
    if (hb_interval < (double)MIN_GAP_US) {
        hb_interval = (double)MIN_GAP_US;
    }
    return hb_interval;
}

static inline double worker_hb_interval_us() {
    double hb_interval = (double)WORKER_HEARTBEAT_INTERVAL;
    hb_interval *= (double)1e6;
    if (hb_interval < (double)MIN_GAP_US) {
        hb_interval = (double)MIN_GAP_US;
    }
    return hb_interval;
}

static inline double worker_check_healthy_us() {
    double hb_interval = (double)WORKER_CHECK_HEALTHY;
    hb_interval *= (double)1e6;
    if (hb_interval < (double)MIN_GAP_US) {
        hb_interval = (double)MIN_GAP_US;
    }
    return hb_interval;
}

static inline status_t sleep_ns(long nanoseconds) {
    if (nanoseconds < 0) {
        return FAILURE;
    }
    struct timespec ts;
    ts.tv_sec = nanoseconds / 1000000000L;
    ts.tv_nsec = nanoseconds % 1000000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        // Retry if interrupted
    }
    return SUCCESS;
}

static inline status_t sleep_us(long microseconds) {
    return sleep_ns(microseconds * 1000L);
}

static inline status_t sleep_ms(long milliseconds) {
    return sleep_ns(milliseconds * 1000000L);
}

static inline status_t sleep_s(double seconds) {
    long ns = (long)(fmin(seconds, 60 * 60 * 24) * 1e9);
    return sleep_ns(ns);
}

static inline uint64_t_status_t get_monotonic_time_ns(const char *label) {
    uint64_t_status_t result;
    result.status = FAILURE;
    result.r_uint64_t = 0;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == -1) {
        LOG_ERROR("%s%s", label, strerror(errno));
        return result;
    }
    result.r_uint64_t = (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
    result.status = SUCCESS;
    return result;
}

#endif
