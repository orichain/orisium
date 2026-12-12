#ifndef ASYNC_BUFFERED_IO_H
#define ASYNC_BUFFERED_IO_H

#include "async/poll.h"

static inline et_result_t async_write_event(oritlsf_pool_t *oritlsf_pool, async_type_t *async, et_buffered_event_id_t *et_buffered_event_id, bool on_out_ready) {
    et_result_t wetr;
    wetr.failure = false;
    wetr.partial = true;
    wetr.event_type = et_buffered_event_id->event_type;
    wetr.status = FAILURE;

    if (wetr.event_type == EIT_USER) {
#if defined(__linux__)
        wetr.failure = true;
        wetr.partial = true;
        wetr.status = FAILURE;
        return wetr;
#else
        EV_SET(&async->event_change[0], et_buffered_event_id->event_id, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
        if (kevent(async->async_fd, &async->event_change[0], 1, NULL, 0, NULL) == -1) {
            wetr.failure = true;
            wetr.partial = true;
            wetr.status = FAILURE;
            return wetr;
        }
        wetr.failure = false;
        wetr.partial = false;
        wetr.status = SUCCESS;
#endif
    } else {
        if (on_out_ready && et_buffered_event_id->buffer->out_size_tb == 0) {
            wetr.failure = false;
            wetr.partial = false;
            wetr.status = SUCCESS;
            return wetr;
        }
        if (!on_out_ready) {
            uint64_t u = 1ULL;
            if (et_buffered_event_id->buffer->out_size_tb == 0) {
                et_buffered_event_id->buffer->out_size_tb = sizeof(uint64_t);
                et_buffered_event_id->buffer->buffer_out = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
                        oritlsf_pool,
                        et_buffered_event_id->buffer->out_size_tb,
                        sizeof(uint8_t)
                        );
                if (!et_buffered_event_id->buffer->buffer_out) {
                    et_buffered_event_id->buffer->out_size_tb = 0;
                    et_buffered_event_id->buffer->out_size_c = 0;
                    wetr.failure = true;
                    wetr.partial = true;
                    wetr.status = FAILURE_NOMEM;
                    return wetr;
                }
                memcpy(et_buffered_event_id->buffer->buffer_out, &u, sizeof(uint64_t));
            } else {
                ssize_t old_out_size_tb = et_buffered_event_id->buffer->out_size_tb;
                et_buffered_event_id->buffer->out_size_tb += sizeof(uint64_t);
                et_buffered_event_id->buffer->buffer_out = (uint8_t *)oritlsf_realloc(__FILE__, __LINE__,
                        oritlsf_pool,
                        et_buffered_event_id->buffer->buffer_out,
                        et_buffered_event_id->buffer->out_size_tb * sizeof(uint8_t)
                        );
                if (!et_buffered_event_id->buffer->buffer_out) {
                    et_buffered_event_id->buffer->out_size_tb = 0;
                    et_buffered_event_id->buffer->out_size_c = 0;
                    wetr.failure = true;
                    wetr.partial = true;
                    wetr.status = FAILURE_NOMEM;
                    return wetr;
                }
                memcpy(et_buffered_event_id->buffer->buffer_out + old_out_size_tb, &u, sizeof(uint64_t));
            }
        }
        while (true) {
            ssize_t wsize = write(et_buffered_event_id->event_id, et_buffered_event_id->buffer->buffer_out + et_buffered_event_id->buffer->out_size_c, et_buffered_event_id->buffer->out_size_tb - et_buffered_event_id->buffer->out_size_c);
            if (wsize < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (et_buffered_event_id->buffer->out_size_tb == et_buffered_event_id->buffer->out_size_c) {
                        wetr.failure = false;
                        wetr.partial = false;
                        wetr.status = SUCCESS_EAGNEWBLK;
                    } else {
                        wetr.failure = false;
                        wetr.partial = true;
                        wetr.status = FAILURE_EAGNEWBLK;
                    }
                    break;
                } else {
                    oritlsf_free(oritlsf_pool, (void **)&et_buffered_event_id->buffer->buffer_out);
                    et_buffered_event_id->buffer->out_size_tb = 0;
                    et_buffered_event_id->buffer->out_size_c = 0;
                    wetr.failure = true;
                    wetr.partial = true;
                    wetr.status = FAILURE;
                    break;
                }
            }
            if (wsize > 0) {
                et_buffered_event_id->buffer->out_size_c += wsize;
            }
            if (wsize == 0) {
                oritlsf_free(oritlsf_pool, (void **)&et_buffered_event_id->buffer->buffer_out);
                et_buffered_event_id->buffer->out_size_tb = 0;
                et_buffered_event_id->buffer->out_size_c = 0;
                wetr.failure = true;
                wetr.partial = true;
                wetr.status = FAILURE;
                break;
            }
            if (et_buffered_event_id->buffer->out_size_tb == et_buffered_event_id->buffer->out_size_c) {
                wetr.failure = false;
                wetr.partial = false;
                wetr.status = SUCCESS;
                break;
            }
        }
    }
    return wetr;
}

static inline et_result_t async_read_event(oritlsf_pool_t *oritlsf_pool, et_buffered_event_id_t *et_buffered_event_id) {
    et_result_t retr;
    retr.failure = false;
    retr.partial = true;
    retr.event_type = et_buffered_event_id->event_type;
    retr.status = FAILURE;

    if (retr.event_type == EIT_USER) {
#if defined(__linux__)
        retr.failure = true;
        retr.partial = true;
        retr.status = FAILURE;
        return retr;
#else
        retr.failure = false;
        retr.partial = false;
        retr.status = SUCCESS;
#endif
    } else if (retr.event_type == EIT_TIMER) {
#if defined(__linux__)
        retr.failure = true;
        retr.partial = true;
        retr.status = FAILURE;
        return retr;
#else
        retr.failure = false;
        retr.partial = false;
        retr.status = SUCCESS;
#endif
    } else {
        if (et_buffered_event_id->buffer->in_size_tb == 0) {
            et_buffered_event_id->buffer->in_size_tb = sizeof(uint64_t);
            et_buffered_event_id->buffer->buffer_in = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
                    oritlsf_pool,
                    et_buffered_event_id->buffer->in_size_tb,
                    sizeof(uint8_t)
                    );
            if (!et_buffered_event_id->buffer->buffer_in) {
                et_buffered_event_id->buffer->read_step = 0;
                et_buffered_event_id->buffer->out_size_tb = 0;
                et_buffered_event_id->buffer->out_size_c = 0;
                retr.failure = true;
                retr.partial = true;
                retr.status = FAILURE_NOMEM;
                return retr;
            }
        }
        while (true) {
            ssize_t rsize = read(et_buffered_event_id->event_id, et_buffered_event_id->buffer->buffer_in + et_buffered_event_id->buffer->in_size_c, et_buffered_event_id->buffer->in_size_tb-et_buffered_event_id->buffer->in_size_c);
            if (rsize < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (et_buffered_event_id->buffer->in_size_tb == et_buffered_event_id->buffer->in_size_c) {
                        retr.failure = false;
                        retr.partial = false;
                        retr.status = SUCCESS_EAGNEWBLK;
                    } else {
                        retr.failure = false;
                        retr.partial = true;
                        retr.status = FAILURE_EAGNEWBLK;
                    }
                    break;
                } else {
                    oritlsf_free(oritlsf_pool, (void **)&et_buffered_event_id->buffer->buffer_in);
                    et_buffered_event_id->buffer->read_step = 0;
                    et_buffered_event_id->buffer->in_size_tb = 0;
                    et_buffered_event_id->buffer->in_size_c = 0;
                    retr.failure = true;
                    retr.partial = true;
                    retr.status = FAILURE;
                    break;
                }
            }
            if (rsize > 0) {
                et_buffered_event_id->buffer->in_size_c += rsize;
            }
            if (rsize == 0) {
                oritlsf_free(oritlsf_pool, (void **)&et_buffered_event_id->buffer->buffer_in);
                et_buffered_event_id->buffer->read_step = 0;
                et_buffered_event_id->buffer->in_size_tb = 0;
                et_buffered_event_id->buffer->in_size_c = 0;
                retr.failure = true;
                retr.partial = true;
                retr.status = FAILURE;
                break;
            }
            if (et_buffered_event_id->buffer->in_size_tb == et_buffered_event_id->buffer->in_size_c) {
                retr.failure = false;
                retr.partial = false;
                retr.status = SUCCESS;
                break;
            }
        }
    }
    return retr;
}

#endif
