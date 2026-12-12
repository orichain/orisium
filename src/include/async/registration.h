#ifndef ASYNC_REGISTRATION_H
#define ASYNC_REGISTRATION_H

#include "async/poll.h"

static inline status_t async_create_event(const char* label, int *event_fd, event_type_t event_type) {
    if (event_type == EIT_FD) {
#if defined(__linux__)
        *event_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (*event_fd == -1) {
            LOG_ERROR("%sGagal membuat eventfd: %s", label, strerror(errno));
            return FAILURE;
        }
        LOG_DEBUG("%sBerhasil membuat eventfd %d", label, *event_fd);
#else
        return FAILURE;
#endif
    } else {
        *event_fd = GENERATE_EVENT_ID();
        if (*event_fd == -1) {
            LOG_ERROR("%sGagal membuat eventfd", label);
            return FAILURE;
        }
        LOG_DEBUG("%sBerhasil membuat eventfd %d", label, *event_fd);
    }
    return SUCCESS;
}

static inline status_t async_create_timerfd(const char* label, int *timer_fd, event_type_t event_type) {
    if (event_type == EIT_FD) {
#if defined(__linux__)
        *timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
        if (*timer_fd == -1) {
            LOG_ERROR("%sGagal membuat timerfd: %s", label, strerror(errno));
            return FAILURE;
        }
#else
        return FAILURE;
#endif
    } else {
        *timer_fd = GENERATE_EVENT_ID();
        if (*timer_fd == -1) {
            LOG_ERROR("%sGagal membuat timerfd", label);
            return FAILURE;
        }
    }
    return SUCCESS;
}

static inline status_t async_set_timerfd_time(const char* label, int *timer_fd,
        time_t initial_sec, long initial_nsec,
        time_t interval_sec, long interval_nsec
        )
{
#if defined(__linux__)
    struct itimerspec new_value;
    new_value.it_value.tv_sec = initial_sec;
    new_value.it_value.tv_nsec = initial_nsec;
    new_value.it_interval.tv_sec = interval_sec;
    new_value.it_interval.tv_nsec = interval_nsec;
    if (timerfd_settime(*timer_fd, 0, &new_value, NULL) == -1) {
        LOG_ERROR("%sGagal set time timerfd (FD %d): %s", label, *timer_fd, strerror(errno));
        return FAILURE;
    }
#else
    return FAILURE;
#endif
    return SUCCESS;
}

static inline status_t async_create_in_event(
        const char* label,
        async_type_t *async,
        int *fd
        )
{
#if defined(__linux__)
    async->event.events = EPOLLIN | EPOLLRDHUP | EPOLLET;
    async->event.data.fd = *fd;

    if (epoll_ctl(async->async_fd,
                EPOLL_CTL_ADD,
                *fd,
                &async->event) == -1) {
        LOG_ERROR("%sepoll add failed: %s",
                label, strerror(errno));
        return FAILURE;
    }
#else
    EV_SET(&async->event_change[0], *fd,
            EVFILT_READ,
            EV_ADD | EV_ENABLE | EV_CLEAR,
            0, 0, NULL);
    if (kevent(async->async_fd,
                &async->event_change[0], 1,
                NULL, 0, NULL) == -1) {
        LOG_ERROR("%skqueue READ add failed: %s",
                label, strerror(errno));
        return FAILURE;
    }
#endif
    return SUCCESS;
}

static inline status_t async_create_inout_event(
        const char* label,
        async_type_t *async,
        int *fd,
        event_type_t event_type
        )
{
    if (event_type == EIT_FD) {
#if defined(__linux__)
        async->event.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET;
        async->event.data.fd = *fd;
        if (epoll_ctl(async->async_fd,
                    EPOLL_CTL_ADD,
                    *fd,
                    &async->event) == -1) {
            LOG_ERROR("%sepoll add failed: %s",
                    label, strerror(errno));
            return FAILURE;
        }
#else
        EV_SET(&async->event_change[0], *fd,
                EVFILT_READ,
                EV_ADD | EV_ENABLE | EV_CLEAR,
                0, 0, NULL);
        EV_SET(&async->event_change[1], *fd,
                EVFILT_WRITE,
                EV_ADD | EV_ENABLE | EV_CLEAR,
                0, 0, NULL);
        if (kevent(async->async_fd,
                    async->event_change, 2,
                    NULL, 0, NULL) == -1) {
            LOG_ERROR("%skqueue READ/WRITE add failed: %s", label, strerror(errno));
            return FAILURE;
        }
#endif
    } else {
#if defined(__linux__)
        return FAILURE;
#else
        EV_SET(&async->event_change[0], *fd,
                EVFILT_USER,
                EV_ADD | EV_ENABLE | EV_CLEAR,
                0, 0, NULL);
        if (kevent(async->async_fd,
                    async->event_change, 1,
                    NULL, 0, NULL) == -1) {
            LOG_ERROR("%skqueue USER add failed: %s", label, strerror(errno));
            return FAILURE;
        }
#endif
    }
    return SUCCESS;
}

static inline status_t async_delete_event(const char* label, async_type_t *async, int *fd_to_delete, event_type_t event_type) {
    if (*fd_to_delete != -1) {
#if defined(__linux__)
        if (epoll_ctl(async->async_fd, EPOLL_CTL_DEL, *fd_to_delete, NULL) == -1) {
            LOG_ERROR("%s%s", label, strerror(errno));
            return FAILURE;
        }
#else
        struct kevent *ch = async->event_change;
        int chc = 1;
        switch (event_type) {
            case EIT_USER: {
                               EV_SET(&ch[0], *fd_to_delete, EVFILT_USER, EV_DELETE, 0, 0, NULL);
                               chc = 1;
                               break;
                           }
            case EIT_TIMER: {
                                EV_SET(&ch[0], *fd_to_delete, EVFILT_TIMER, EV_DELETE, 0, 0, NULL);
                                chc = 1;
                                break;
                            }
            default:
                            EV_SET(&ch[0], *fd_to_delete, EVFILT_READ,  EV_DELETE, 0, 0, NULL);
                            EV_SET(&ch[1], *fd_to_delete, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
                            chc = 2;
        }
        if (kevent(async->async_fd, ch, chc, NULL, 0, NULL) == -1) {
            LOG_DEBUG("%sGagal menghapus event (mungkin sudah ditutup): %s",
                    label, strerror(errno));
        }
#endif
    }
    return SUCCESS;
}

static inline status_t async_create_timer_oneshot(const char* label, async_type_t *async , int *file_descriptor, double timer_interval, event_type_t event_type) {
    bool closed = (*file_descriptor == -1);
    if (closed) {
        if (async_create_timerfd(label, file_descriptor, event_type) != SUCCESS) {
            return FAILURE;
        }
    }
    if (event_type == EIT_FD) {
        if (async_set_timerfd_time(label, file_descriptor,
                    (time_t)timer_interval,
                    (long)((timer_interval - (time_t)timer_interval) * 1e9),
                    (time_t)0,
                    (long)0) != SUCCESS)
        {
            return FAILURE;
        }
        if (closed) {
            if (async_create_in_event(label, async, file_descriptor) != SUCCESS) {
                return FAILURE;
            }
        }
    } else {
#if defined(__linux__)
        return FAILURE;
#else
        if (timer_interval <= (double)0.00000001) {
            async_delete_event(label, async, file_descriptor, event_type);
            return SUCCESS;
        }
        uint64_t timeout_ns = (int64_t)(timer_interval * 1000000000.0);
        EV_SET(&async->event_change[0], *file_descriptor,
                EVFILT_TIMER,
                EV_ADD | EV_ENABLE | EV_ONESHOT,
                NOTE_NSECONDS, timeout_ns, NULL);
        if (kevent(async->async_fd,
                    &async->event_change[0], 1,
                    NULL, 0, NULL) == -1) {
            LOG_ERROR("%skqueue TIMER add failed: %s",
                    label, strerror(errno));
            return FAILURE;
        }
#endif
    }
    return SUCCESS;
}

static inline status_t async_update_timer_oneshot(const char* label, async_type_t *async, int *file_descriptor, double timer_interval, event_type_t event_type) {
    if (event_type == EIT_FD) {
        if (async_set_timerfd_time(label, file_descriptor,
                    (time_t)timer_interval,
                    (long)((timer_interval - (time_t)timer_interval) * 1e9),
                    (time_t)0,
                    (long)0) != SUCCESS)
        {
            return FAILURE;
        }
    } else {
#if defined(__linux__)
        return FAILURE;
#else
        if (timer_interval <= (double)0.00000001) {
            async_delete_event(label, async, file_descriptor, event_type);
            return SUCCESS;
        }
        uint64_t timeout_ns = (int64_t)(timer_interval * 1000000000.0);
        EV_SET(&async->event_change[0], *file_descriptor,
                EVFILT_TIMER,
                EV_ADD | EV_ENABLE | EV_ONESHOT,
                NOTE_NSECONDS, timeout_ns, NULL);
        if (kevent(async->async_fd,
                    &async->event_change[0], 1,
                    NULL, 0, NULL) == -1) {
            LOG_ERROR("%skqueue TIMER add failed: %s",
                    label, strerror(errno));
            return FAILURE;
        }
#endif
    }
    return SUCCESS;
}

#endif
