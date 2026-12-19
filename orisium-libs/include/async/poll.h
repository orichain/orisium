#ifndef ASYNC_POLL_H
#define ASYNC_POLL_H

#include "constants.h"
#include "log.h"
#include "oritlsf.h"
#include "types.h"
#include "utilities/resources.h"
#include "utilities/timing.h"
#include <errno.h>
#include <stdbool.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/timerfd.h>

typedef struct {
    int async_fd;
    struct epoll_event event;
    struct epoll_event events[MAX_EVENTS];
} async_type_t;
#else
#include <sys/event.h>

typedef struct {
    int async_fd;
    struct kevent event_change[2];
    struct kevent events[MAX_EVENTS];
} async_type_t;

#define ASYNC_IN_FLAG  (1 << 0)
#define ASYNC_OUT_FLAG (1 << 1)
#define ASYNC_HUP_FLAG (1 << 2)
#define ASYNC_ERR_FLAG (1 << 3)
#define ASYNC_RDHUP_FLAG (1 << 4)
#endif

#if defined(__linux__)
static inline bool async_event_is_HUP(uint32_t events) {
    return events & EPOLLHUP;
}
static inline bool async_event_is_ERR(uint32_t events) {
    return events & EPOLLERR;
}
static inline bool async_event_is_RDHUP(uint32_t events) {
    return events & EPOLLRDHUP;
}
static inline bool async_event_is_IN(uint32_t events) {
    return events & EPOLLIN;
}
static inline bool async_event_is_OUT(uint32_t events) {
    return events & EPOLLOUT;
}
#else
static inline bool async_event_is_HUP(uint32_t events_flags) {
    return events_flags & ASYNC_HUP_FLAG;
}
static inline bool async_event_is_ERR(uint32_t events_flags) {
    return events_flags & ASYNC_ERR_FLAG;
}
static inline bool async_event_is_RDHUP(uint32_t events_flags) {
    return events_flags & ASYNC_RDHUP_FLAG;
}
static inline bool async_event_is_IN(uint32_t events_flags) {
    return events_flags & ASYNC_IN_FLAG;
}
static inline bool async_event_is_OUT(uint32_t events_flags) {
    return events_flags & ASYNC_OUT_FLAG;
}
#endif

static inline int_status_t async_getfd(const char* label, async_type_t *async, int n) {
    int_status_t result;
    result.r_int = -1;
    if (n < 0 || n >= MAX_EVENTS) {
        LOG_ERROR("%sOOIDX", label);
        result.status = FAILURE_OOIDX;
        return result;
    }
#if defined(__linux__)
    result.r_int = async->events[n].data.fd;
#else
    result.r_int = (int)async->events[n].ident;
#endif
    if (result.r_int == -1) {
        LOG_ERROR("%sfd sudah tidak valid, mungkin sudah diubah dari tempat lain. (Mis. oprasi pointer).", label);
        result.status = FAILURE;
        return result;
    }
    result.status = SUCCESS;
    return result;
}

static inline uint32_t_status_t async_getevents(const char* label, async_type_t *async, int n) {
    uint32_t_status_t result;
    result.r_uint32_t = 0;
    if (n < 0 || n >= MAX_EVENTS) {
        LOG_ERROR("%sOOIDX", label);
        result.status = FAILURE_OOIDX;
        return result;
    }
#if defined(__linux__)
    result.r_uint32_t = async->events[n].events;
#else
    if (
            async->events[n].filter == EVFILT_READ ||
            async->events[n].filter == EVFILT_USER ||
            async->events[n].filter == EVFILT_TIMER
       )
    {
        result.r_uint32_t |= ASYNC_IN_FLAG;
    }
    if (async->events[n].filter == EVFILT_WRITE) {
        result.r_uint32_t |= ASYNC_OUT_FLAG;
    }
    if (async->events[n].flags & EV_EOF) {
        result.r_uint32_t |= ASYNC_HUP_FLAG | ASYNC_RDHUP_FLAG;
    }
    if (async->events[n].flags & EV_ERROR) {
        result.r_uint32_t |= ASYNC_ERR_FLAG;
    }
#endif
    result.status = SUCCESS;
    return result;
}

static inline int_status_t async_wait(const char* label, async_type_t *async) {
    int_status_t result;
    result.r_int = -1;
#if defined(__linux__)
    result.r_int = epoll_wait(async->async_fd, async->events, MAX_EVENTS, -1);
#else
    struct timespec *timeout = NULL;
    result.r_int = kevent(async->async_fd, NULL, 0, async->events, MAX_EVENTS, timeout);
#endif
    if (result.r_int == -1) {
        if (errno == EINTR) {
            result.status = FAILURE_EINTR;
            return result;
        } else if (errno == EBADF) {
            result.status = FAILURE_EBADF;
            LOG_ERROR("%sEBADF %s", label, strerror(errno));
            return result;
        }
        LOG_ERROR("%s%s", label, strerror(errno));
        result.status = FAILURE;
        return result;
    }
    result.status = SUCCESS;
    return result;
}

static inline status_t async_create(const char* label, async_type_t *async) {
#if defined(__linux__)
    async->async_fd = epoll_create1(0);
    if (async->async_fd == -1) {
        LOG_ERROR("%sGagal membuat epoll fd: %s", label, strerror(errno));
        return FAILURE;
    }
#else
    async->async_fd = kqueue();
    if (async->async_fd == -1) {
        LOG_ERROR("%sGagal membuat kqueue fd: %s", label, strerror(errno));
        return FAILURE;
    }
#endif
    LOG_DEBUG("%sBerhasil membuat async fd %d", label, async->async_fd);
    return SUCCESS;
}

#endif
