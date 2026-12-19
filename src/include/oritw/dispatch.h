#ifndef ORITW_DISPATCH_H
#define ORITW_DISPATCH_H

#include "oritw/schedule.h"

static inline timer_event_t *oritw_pop_ready_queue(ori_timer_wheel_t *timer) {
    return timer_event_pop_head(&timer->ready_queue_head, &timer->ready_queue_tail);
}

static inline status_t oritw_process_expired_level(
        ori_timer_wheel_t *timer,
        uint16_t start_index,
        uint16_t end_index
        ) {
    timer_wheel_t *wheel = &timer->timer_wheel;
    uint16_t current_bucket_index = start_index;
    while (true) {
        timer_bucket_t *bucket = &wheel->buckets[current_bucket_index];
        timer_event_t *cur = bucket->head;
        uint64_t new_min_exp = ULLONG_MAX;
        while (cur) {
            timer_event_t *next = cur->next;
            timer_event_remove(&bucket->head, &bucket->tail, cur);
            if (cur->expiration_tick <= timer->global_current_tick) {
                timer_event_sorting_remove(&timer->sorting_queue_head, &timer->sorting_queue_tail, cur);
                timer_event_add_tail(&timer->ready_queue_head, &timer->ready_queue_tail, cur);
            } else {
                /* Strict total ordering is intentionally NOT enforced here */
                /*
                 * DESIGN NOTE:
                 * Timer wheel processes timers in bucket-level windows, not strict global
                 * expiration order. A timer with a later absolute expiration may be processed
                 * before an earlier one if they fall into different buckets within the same
                 * advance window.
                 *
                 * This behavior is intentional and is the core trade-off of an O(1) timer wheel:
                 * it guarantees no early execution, high throughput, and scalability to millions
                 * of timers, at the cost of strict total ordering.
                 *
                 * DO NOT "fix" this by enforcing strict ordering; doing so will break
                 * performance and defeat the timer wheel design.
                 *
                 * if (timer->sorting_queue_head != NULL) {
                 *   timer_event_t *cur_min = timer->sorting_queue_head;
                 *   while (cur_min) {
                 *       timer_event_t *cur_min_next = cur_min->next;
                 *       if (cur_min != cur) {
                 *           if (cur_min->expiration_tick <= cur->expiration_tick) {
                 * <<<<=================================================
                 * <<<<=================================================
                 *           } else {
                 *               break;
                 *           }
                 *       }
                 *       cur_min = cur_min_next;
                 *   }
                 * }
                 */
                timer_event_add_tail(&bucket->head, &bucket->tail, cur);
                cur->bucket_index = current_bucket_index;
                if (cur->expiration_tick < new_min_exp) {
                    new_min_exp = cur->expiration_tick;
                }
            }
            cur = next;
        }
        bucket->min_expiration = new_min_exp;
        min_heap_update(&wheel->min_heap, current_bucket_index, bucket->min_expiration);
        if (current_bucket_index == end_index) break;
        current_bucket_index = (current_bucket_index + 1) & WHEEL_MASK;
    }
    oritw_find_earliest_event(timer, NULL);
    return SUCCESS;
}

static inline status_t oritw_advance_time_and_process_expired_internal(
        ori_timer_wheels_t *timers,
        uint32_t shard_index,
        uint64_t ticks_to_advance
        )
{
    ori_timer_wheel_t *timer = timers->timer[shard_index];
    uint64_t remaining_ticks = ticks_to_advance;
    while (remaining_ticks > 0) {
        uint16_t level_start_index = timer->timer_wheel.current_index;
        uint64_t buckets_until_wrap = WHEEL_SIZE - level_start_index;
        uint64_t chunk_advance = remaining_ticks < buckets_until_wrap ? remaining_ticks : buckets_until_wrap;
        if (chunk_advance == 0) break;
        if (chunk_advance > 1000) chunk_advance = 1000;
        uint16_t level_end_index = (level_start_index + chunk_advance) & WHEEL_MASK;
        timer->timer_wheel.current_index = level_end_index;
        timer->global_current_tick += chunk_advance;
        if (oritw_process_expired_level(timer, level_start_index, level_end_index) != SUCCESS) {
            return FAILURE;
        }
        remaining_ticks -= chunk_advance;
    }
    return SUCCESS;
}

static inline status_t oritw_advance_time_and_process_expired(
        const char *label,
        async_type_t *async,
        ori_timer_wheels_t *timers,
        uint32_t shard_index,
        uint64_t ticks_to_advance
        )
{
    if (ticks_to_advance == 0) {
        return SUCCESS;
    }
    ori_timer_wheel_t *timer = timers->timer[shard_index];
    if (!timer) {
        return FAILURE;
    }
    if (oritw_advance_time_and_process_expired_internal(timers, shard_index, ticks_to_advance) != SUCCESS) {
        return FAILURE;
    }
    uint64_t min_abs_expiration = min_heap_get_min(&timer->timer_wheel.min_heap);
    if (min_abs_expiration != ULLONG_MAX) {
        uint64_t_status_t system_tick = get_monotonic_time_ns(label);
        if (system_tick.status != SUCCESS) {
            return FAILURE;
        }
        double double_system_tick = (double)system_tick.r_uint64_t / (double)1e3;
        uint64_t ull_system_tick = (uint64_t)ceil(double_system_tick);
        ull_system_tick -= timer->initial_system_tick;
        if (ull_system_tick > timer->global_current_tick) {
            uint64_t tta_plus = ull_system_tick - timer->global_current_tick;
            if (oritw_advance_time_and_process_expired_internal(timers, shard_index, tta_plus) != SUCCESS) {
                return FAILURE;
            }
        }
    }
    return oritw_reschedule_main_timer(label, async, timers, shard_index);
}

#endif
