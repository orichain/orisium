#ifndef ORITW_LIFECYCLE_H
#define ORITW_LIFECYCLE_H

#include "oritw/schedule.h"

static inline status_t oritw_setup(const char *label, oritlsf_pool_t *pool, async_type_t *async, ori_timer_wheels_t *timers) {
    if (!timers) {
        return FAILURE_NOMEM;
    }
    timers->add_event_fd = (et_buffered_event_id_t *)oritlsf_calloc(__FILE__, __LINE__,
            pool,
            1,
            sizeof(et_buffered_event_id_t)
            );
    timers->add_event_fd->event_id = -1;
#if defined(__NetBSD__) || defined(__OpenBSD__) || defined(__FreeBSD__)
    timers->add_event_fd->event_type = EIT_USER;
#else
    timers->add_event_fd->event_type = EIT_FD;
#endif
    timers->add_event_fd->buffer = (et_buffer_t *)oritlsf_calloc(__FILE__, __LINE__,
            pool,
            1,
            sizeof(et_buffer_t)
            );
    timers->add_event_fd->buffer->read_step = 0;
    timers->add_event_fd->buffer->buffer_in = NULL;
    timers->add_event_fd->buffer->in_size_tb = 0;
    timers->add_event_fd->buffer->in_size_c = 0;
    timers->add_event_fd->buffer->buffer_out = NULL;
    timers->add_event_fd->buffer->out_size_tb = 0;
    timers->add_event_fd->buffer->out_size_c = 0;
    timers->add_queue_head = NULL;
    timers->add_queue_tail = NULL;
    for (uint32_t llv = 0; llv < MAX_TIMER_SHARD; ++llv) {
        timers->timer[llv] = (ori_timer_wheel_t *)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ori_timer_wheel_t));
        if (!timers->timer[llv]) {
            return FAILURE_NOMEM;
        }
        ori_timer_wheel_t *tw = timers->timer[llv];
        tw->tick_event_fd = (et_buffered_event_id_t *)oritlsf_calloc(__FILE__, __LINE__,
                pool,
                1,
                sizeof(et_buffered_event_id_t)
                );
        tw->tick_event_fd->event_id = -1;
#if defined(__NetBSD__) || defined(__OpenBSD__) || defined(__FreeBSD__)
        tw->tick_event_fd->event_type = EIT_TIMER;
#else
        tw->tick_event_fd->event_type = EIT_FD;
#endif
        tw->tick_event_fd->buffer = (et_buffer_t *)oritlsf_calloc(__FILE__, __LINE__,
                pool,
                1,
                sizeof(et_buffer_t)
                );
        tw->tick_event_fd->buffer->read_step = 0;
        tw->tick_event_fd->buffer->buffer_in = NULL;
        tw->tick_event_fd->buffer->in_size_tb = 0;
        tw->tick_event_fd->buffer->in_size_c = 0;
        tw->tick_event_fd->buffer->buffer_out = NULL;
        tw->tick_event_fd->buffer->out_size_tb = 0;
        tw->tick_event_fd->buffer->out_size_c = 0;
        tw->timeout_event_fd = (et_buffered_event_id_t *)oritlsf_calloc(__FILE__, __LINE__,
                pool,
                1,
                sizeof(et_buffered_event_id_t)
                );
        tw->timeout_event_fd->event_id = -1;
#if defined(__NetBSD__) || defined(__OpenBSD__) || defined(__FreeBSD__)
        tw->timeout_event_fd->event_type = EIT_USER;
#else
        tw->timeout_event_fd->event_type = EIT_FD;
#endif
        tw->timeout_event_fd->buffer = (et_buffer_t *)oritlsf_calloc(__FILE__, __LINE__,
                pool,
                1,
                sizeof(et_buffer_t)
                );
        tw->timeout_event_fd->buffer->read_step = 0;
        tw->timeout_event_fd->buffer->buffer_in = NULL;
        tw->timeout_event_fd->buffer->in_size_tb = 0;
        tw->timeout_event_fd->buffer->in_size_c = 0;
        tw->timeout_event_fd->buffer->buffer_out = NULL;
        tw->timeout_event_fd->buffer->out_size_tb = 0;
        tw->timeout_event_fd->buffer->out_size_c = 0;
        tw->sorting_queue_head = NULL;
        tw->sorting_queue_tail = NULL;
        tw->ready_queue_head = NULL;
        tw->ready_queue_tail = NULL;
        tw->initial_system_tick = 0ULL;
        tw->global_current_tick = 0;
        tw->last_delay_us = 0.0;
        tw->next_expiration_tick = ULLONG_MAX;
        timer_wheel_t *wheel = &tw->timer_wheel;
        wheel->current_index = 0;
        wheel->tick_factor = 1;
        min_heap_init(&wheel->min_heap);
        for (uint32_t s = 0; s < WHEEL_SIZE; ++s) {
            wheel->buckets[s].head = NULL;
            wheel->buckets[s].tail = NULL;
            wheel->buckets[s].min_expiration = ULLONG_MAX;
        }
    }
    return SUCCESS;
}

static inline void oritw_cleanup(const char *label, oritlsf_pool_t *pool, async_type_t *async, ori_timer_wheels_t *timers) {
    if (!timers) return;
    for (uint32_t llv = 0; llv < MAX_TIMER_SHARD; ++llv) {
        ori_timer_wheel_t *tw = timers->timer[llv];
        if (!tw) continue;
        tw->initial_system_tick = 0ULL;
        timer_event_sorting_remove_all(
                &tw->sorting_queue_head,
                &tw->sorting_queue_tail
                );
        timer_event_cleanup(pool, &tw->ready_queue_head, &tw->ready_queue_tail);
        timer_wheel_t *wheel = &tw->timer_wheel;
        for (uint32_t s = 0; s < WHEEL_SIZE; ++s) {
            timer_bucket_t *bucket = &wheel->buckets[s];
            timer_event_cleanup(pool, &bucket->head, &bucket->tail);
            bucket->head = NULL;
            bucket->tail = NULL;
            bucket->min_expiration = ULLONG_MAX;
        }
        for (uint32_t i = 0; i < wheel->min_heap.size; ++i) {
            wheel->min_heap.nodes[i].expiration_tick = ULLONG_MAX;
        }
        tw->sorting_queue_head = NULL;
        tw->sorting_queue_tail = NULL;
        tw->ready_queue_head = NULL;
        tw->ready_queue_tail = NULL;
        tw->global_current_tick = 0;
        tw->next_expiration_tick = ULLONG_MAX;
        tw->last_delay_us = 0.0;
        async_delete_event(label, async, &tw->tick_event_fd->event_id, tw->tick_event_fd->event_type);
        CLOSE_EVENT_ID(pool, &tw->tick_event_fd);
        async_delete_event(label, async, &tw->timeout_event_fd->event_id, tw->timeout_event_fd->event_type);
        CLOSE_EVENT_ID(pool, &tw->timeout_event_fd);
        oritlsf_free(pool, (void **)&tw);
        timers->timer[llv] = NULL;
    }
    timer_id_cleanup(pool, &timers->add_queue_head, &timers->add_queue_tail);
    async_delete_event(label, async, &timers->add_event_fd->event_id, timers->add_event_fd->event_type);
    CLOSE_EVENT_ID(pool, &timers->add_event_fd);
}

#endif
