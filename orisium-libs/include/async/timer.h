#ifndef ASYNC_TIMER_H
#define ASYNC_TIMER_H

#include "async/registration.h"

typedef struct {
#if defined(__linux__)
    int fd;
#else
    bool armed;
#endif
} async_timer_t;

static inline void async_timer_init(async_timer_t *timer) {
#if defined(__linux__)
    timer->fd = -1;
#else
    timer->armed = false;
#endif
}

static inline status_t async_timer_arm_us(const char *label, async_type_t *async,
        async_timer_t *timer, uint64_t delay_us) {
    if (delay_us == 0 || delay_us > INT64_MAX / 1000) {
        LOG_ERROR("%sInvalid one-shot timer delay.", label);
        return FAILURE;
    }
#if defined(__linux__)
    bool create = timer->fd == -1;
    status_t status = async_create_timer_oneshot(label, async, &timer->fd,
            (double)delay_us / 1e6, EIT_FD);
    if (status != SUCCESS && create) {
        CLOSE_FD(&timer->fd);
    }
    return status;
#else
    /* Use a stable, full-width ident for the timer's lifetime. */
    struct kevent change;
    EV_SET(&change, (uintptr_t)timer, EVFILT_TIMER,
            EV_ADD | EV_ENABLE | EV_ONESHOT, NOTE_NSECONDS, (int64_t)(delay_us * 1000), NULL);
    if (kevent(async->async_fd, &change, 1, NULL, 0, NULL) == -1) {
        LOG_ERROR("%skqueue TIMER arm failed: %s", label, strerror(errno));
        return FAILURE;
    }
    timer->armed = true;
    return SUCCESS;
#endif
}

static inline bool async_timer_matches(const async_type_t *async, const async_timer_t *timer, int n) {
#if defined(__linux__)
    return timer->fd != -1 && async->events[n].data.fd == timer->fd;
#else
    return timer->armed && async->events[n].filter == EVFILT_TIMER &&
        async->events[n].ident == (uintptr_t)timer;
#endif
}

static inline status_t async_timer_consume(const char *label, async_type_t *async,
        async_timer_t *timer, int n) {
    uint32_t_status_t events = async_getevents(label, async, n);
    if (events.status != SUCCESS || async_event_is_ERR(events.r_uint32_t) ||
            async_event_is_HUP(events.r_uint32_t)) {
        LOG_ERROR("%sOne-shot timer event failed.", label);
        return FAILURE;
    }
    if (!async_event_is_IN(events.r_uint32_t)) {
        return SUCCESS_EAGNEWBLK;
    }
#if defined(__linux__)
    uint64_t expirations;
    ssize_t bytes_read;
    do {
        bytes_read = read(timer->fd, &expirations, sizeof(expirations));
    } while (bytes_read == -1 && errno == EINTR);
    if (bytes_read == -1 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        return SUCCESS_EAGNEWBLK;
    }
    if (bytes_read != (ssize_t)sizeof(expirations)) {
        LOG_ERROR("%sFailed to read timerfd.", label);
        return FAILURE;
    }
#else
    /* kqueue removes an EV_ONESHOT timer when it delivers the event. */
    timer->armed = false;
#endif
    return SUCCESS;
}

static inline void async_timer_close(const char *label, async_type_t *async, async_timer_t *timer) {
#if defined(__linux__)
    CLOSE_FD(&timer->fd);
#else
    if (!timer->armed) return;

    struct kevent change;
    EV_SET(&change, (uintptr_t)timer, EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
    if (kevent(async->async_fd, &change, 1, NULL, 0, NULL) == -1 && errno != ENOENT) {
        LOG_ERROR("%skqueue TIMER delete failed: %s", label, strerror(errno));
    }
    timer->armed = false;
#endif
}

#endif
