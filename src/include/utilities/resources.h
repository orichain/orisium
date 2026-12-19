#ifndef UTILITIES_RESOURCES_H
#define UTILITIES_RESOURCES_H

#if defined(__linux__)
#include <endian.h>
#else
#include <sys/endian.h>
#endif

#include "log.h"
#include "oritlsf.h"
#include "randombytes.h"
#include "types.h"
#include "xorshiro128plus.h"
#include <errno.h>
#include <signal.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static inline status_t generate_uint64_t_id(const char* label, uint64_t *out_id) {
    if (out_id == NULL) {
        LOG_ERROR("%sError: out_id cannot be NULL.", label);
        return FAILURE;
    }
    uint8_t output[8];
    uint64_t output_be;
    if (randombytes(output, 8) != 0) {
        LOG_ERROR("%sError: randombytes.", label);
        return FAILURE;
    }
    memcpy(&output_be, output, 8);
    *out_id = be64toh(output_be);
    return SUCCESS;
}

static inline status_t generate_si_id(const char* label, uint8_t session_index, uint64_t *out_id) {
    if (out_id == NULL) {
        LOG_ERROR("%sError: out_id cannot be NULL.", label);
        return FAILURE;
    }
    uint8_t output[8];
    uint64_t output_be;
    uint8_t output_rand[7];
    if (randombytes(output_rand, 7) != 0) {
        LOG_ERROR("%sError: randombytes.", label);
        return FAILURE;
    }
    output[0] = session_index;
    memcpy(output + 1, output_rand, 7);
    memcpy(&output_be, output, 8);
    *out_id = be64toh(output_be);
    return SUCCESS;
}

static inline status_t read_id_si(const char* label, uint64_t id, uint8_t *session_index) {
    if (session_index == NULL) {
        LOG_ERROR("%sError: si cannot be NULL.", label);
        return FAILURE;
    }
    uint8_t output[8];
    uint64_t output_be = htobe64(id);
    memcpy(output, &output_be, sizeof(uint64_t));
    *session_index = output[0];
    return SUCCESS;
}

static inline status_t ensure_directory_exists(const char *label, const char *path) {
    if (!path) {
        LOG_ERROR("%sNULL path provided to ensure_directory_exists.", label);
        return FAILURE;
    }
    struct stat st;
    if (stat(path, &st) == 0) {
        if (S_ISDIR(st.st_mode)) {
            LOG_DEBUG("%sDirectory already exists: %s", label, path);
            return SUCCESS;
        } else {
            LOG_ERROR("%sPath exists but is not a directory: %s", label, path);
            return FAILURE;
        }
    }
    if (mkdir(path, 0755) == 0) {
        LOG_DEBUG("%sDirectory created: %s", label, path);
        return 0;
    } else {
        LOG_ERROR("%smkdir failed for path '%s': %s", label, path, strerror(errno));
        return FAILURE;
    }
}

//Huruf_besar biar selalu ingat karena akan sering digunakan
static inline void CLOSE_FD(int *fd) {
    if (*fd != -1) {
        close(*fd);
        *fd = -1;
    }
}
//Huruf_besar biar selalu ingat karena akan sering digunakan
static inline void CLOSE_ET_BUFFER(oritlsf_pool_t *pool, et_buffer_t **eb) {
    et_buffer_t *buffer = *eb;
    if (buffer == NULL) return;
    if (buffer->buffer_in != NULL) {
        oritlsf_free(pool, (void **)&buffer->buffer_in);
    }
    if (buffer->buffer_out != NULL) {
        oritlsf_free(pool, (void **)&buffer->buffer_out);
    }
    oritlsf_free(pool, (void **)eb);
}
//Huruf_besar biar selalu ingat karena akan sering digunakan
static inline int GENERATE_EVENT_ID() {
    int new_id;
    do {
        generate_fast_salt((uint8_t *)&new_id, 4);
    } while (new_id == -1);
    return new_id;
}
//Huruf_besar biar selalu ingat karena akan sering digunakan
static inline void CLOSE_EVENT_ID(oritlsf_pool_t *pool, et_buffered_event_id_t **eb_event_id) {
    et_buffered_event_id_t *ee_id = *eb_event_id;
    if (ee_id == NULL) return;
    if (ee_id->event_id != -1) {
        if (ee_id->event_type == EIT_FD) {
            close(ee_id->event_id);
        }
        ee_id->event_id = -1;
    }
    CLOSE_ET_BUFFER(pool, &ee_id->buffer);
    oritlsf_free(pool, (void **)eb_event_id);
}
//Huruf_besar biar selalu ingat karena akan sering digunakan
static inline void CLOSE_UDS(int *uds_fd) {
    if (*uds_fd != 0) {
        close(*uds_fd);
        *uds_fd = 0;
    }
}
//Huruf_besar biar selalu ingat karena akan sering digunakan
static inline void CLOSE_PID(pid_t *pid) {
    if (*pid > 0) {
        kill(*pid, SIGTERM);
        waitpid(*pid, NULL, 0);
        *pid = 0;
    }
}

#endif
