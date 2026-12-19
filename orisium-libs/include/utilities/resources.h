#ifndef UTILITIES_RESOURCES_H
#define UTILITIES_RESOURCES_H

#include <stdatomic.h>
#include <unistd.h>
#include "oritlsf.h"
#include "types.h"

//Huruf_besar biar selalu ingat karena akan sering digunakan
static inline void CLOSE_FD(int *fd) {
    if (*fd != -1) {
        close(*fd);
        *fd = -1;
    }
}

//Huruf_besar biar selalu ingat karena akan sering digunakan
static inline int GENERATE_EVENT_ID() {
    static _Atomic int next_id = 0;
    return atomic_fetch_add(&next_id, 1);
}

//Huruf_besar biar selalu ingat karena akan sering digunakan
static inline void CLOSE_ET_BUFFER(oritlsf_pool_t *pool, et_buffer_t **eb) {
    et_buffer_t *buffer = *eb;
    if (buffer == NULL) {
        return;
    }
    if (buffer->buffer_in != NULL) {
        oritlsf_free(pool, (void **)&buffer->buffer_in);
    }
    if (buffer->buffer_out != NULL) {
        oritlsf_free(pool, (void **)&buffer->buffer_out);
    }
    oritlsf_free(pool, (void **)eb);
}

//Huruf_besar biar selalu ingat karena akan sering digunakan
static inline void CLOSE_EVENT_ID(oritlsf_pool_t *pool, et_buffered_event_id_t **eb_event_id) {
    et_buffered_event_id_t *ee_id = *eb_event_id;
    if (ee_id == NULL) {
        return;
    }
    if (ee_id->event_id != -1) {
        if (ee_id->event_type == EIT_FD) {
            close(ee_id->event_id);
        }
        ee_id->event_id = -1;
    }
    CLOSE_ET_BUFFER(pool, &ee_id->buffer);
    oritlsf_free(pool, (void **)eb_event_id);
}

#endif
