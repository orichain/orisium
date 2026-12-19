#ifndef UTILITIES_NUMERIC_H
#define UTILITIES_NUMERIC_H

#include "constants.h"
#include <stddef.h>
#include <stdint.h>

static inline void insertion_sort_uint64(uint64_t *arr, size_t n) {
    for (size_t i = 1; i < n; ++i) {
        uint64_t key = arr[i];
        size_t j = i;
        while (j > 0 && arr[j - 1] > key) {
            arr[j] = arr[j - 1];
            --j;
        }
        arr[j] = key;
    }
}

static inline void shell_sort_uint64(uint64_t *arr, size_t n) {
    size_t h = 1;
    while (h < n / 3) {
        h = h * 3 + 1;
    }
    while (h >= 1) {
        for (size_t i = h; i < n; i++) {
            uint64_t temp = arr[i];
            size_t j;
            for (j = i; j >= h && arr[j - h] > temp; j -= h) {
                arr[j] = arr[j - h];
            }
            arr[j] = temp;
        }
        h /= 3;
    }
}

static inline size_t quick_sort_partition(uint64_t *arr, size_t low, size_t high) {
    uint64_t pivot = arr[high];
    size_t i = low;
    uint64_t tmp;
    for (size_t j = low; j < high; ++j) {
        if (arr[j] < pivot) {
            tmp = arr[i];
            arr[i] = arr[j];
            arr[j] = tmp;
            i++;
        }
    }
    tmp = arr[i];
    arr[i] = arr[high];
    arr[high] = tmp;
    return i;
}

static inline void quick_sort_uint64_recursive(uint64_t *arr, size_t low, size_t high) {
    if (high - low < ORISORT_THRESHOLD_INSERTION) {
        insertion_sort_uint64(arr + low, high - low + 1);
        return;
    }
    if (low < high) {
        size_t pi = quick_sort_partition(arr, low, high);
        if (pi > 0) quick_sort_uint64_recursive(arr, low, pi - 1);
        quick_sort_uint64_recursive(arr, pi + 1, high);
    }
}

static inline void oritw_sort_uint64(uint64_t *arr, size_t n) {
    if (n <= 1) {
        return;
    }
#if ORITW_MAX_CANDIDATES <= ORISORT_THRESHOLD_INSERTION
    insertion_sort_uint64(arr, n);
#elif ORITW_MAX_CANDIDATES <= ORISORT_THRESHOLD_SHELL
    shell_sort_uint64(arr, n);
#else
    quick_sort_uint64_recursive(arr, 0, n - 1);
#endif
}

static inline float calculate_average(const float* data, int num_elements) {
    if (num_elements == 0) {
        return 0.0f;
    }
    float sum = 0.0f;
    for (int i = 0; i < num_elements; ++i) {
        sum += data[i];
    }
    return sum / (float)num_elements;
}

static inline double calculate_double_average(const double* data, int num_elements) {
    if (num_elements == 0) {
        return (double)0;
    }
    double sum = (double)0;
    for (int i = 0; i < num_elements; ++i) {
        sum += data[i];
    }
    return sum / (double)num_elements;
}

static inline long double calculate_long_double_average(const long double* data, int num_elements) {
    if (num_elements == 0) {
        return (long double)0;
    }
    long double sum = (long double)0;
    for (int i = 0; i < num_elements; ++i) {
        sum += data[i];
    }
    return sum / (long double)num_elements;
}

static inline float calculate_variance(const float* data, int num_elements, float mean) {
    if (num_elements <= 1) {
        return 0.0f;
    }
    float sum_squared_diff = 0.0f;
    for (int i = 0; i < num_elements; ++i) {
        float diff = data[i] - mean;
        sum_squared_diff += diff * diff;
    }
    return sum_squared_diff / (float)(num_elements - 1);
}

static inline double calculate_double_variance(const double* data, int num_elements, double mean) {
    if (num_elements <= 1) {
        return (double)0;
    }
    double sum_squared_diff = (double)0;
    for (int i = 0; i < num_elements; ++i) {
        double diff = data[i] - mean;
        sum_squared_diff += diff * diff;
    }
    return sum_squared_diff / (double)(num_elements - 1);
}

static inline long double calculate_long_double_variance(const long double* data, int num_elements, long double mean) {
    if (num_elements <= 1) {
        return (long double)0;
    }
    long double sum_squared_diff = (long double)0;
    for (int i = 0; i < num_elements; ++i) {
        long double diff = data[i] - mean;
        sum_squared_diff += diff * diff;
    }
    return sum_squared_diff / (long double)(num_elements - 1);
}

#endif
