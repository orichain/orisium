#ifndef IPC_RECEIVE_H
#define IPC_RECEIVE_H

#include "ipc/protocol.h"
#include "utilities.h"

static inline et_result_t receive_ipc_raw_protocol_message(oritlsf_pool_t *pool, int *uds_fd, et_buffer_t *buffer) {
    et_result_t retr;
    retr.failure = false;
    retr.partial = true;
    retr.event_type = EIT_FD;
    retr.status = FAILURE;
    if (buffer->read_step == 0) {
        if (buffer->in_size_tb == 0) {
            buffer->in_size_tb = IPC_LENGTH_PREFIX_BYTES;
            buffer->buffer_in = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
                    pool,
                    buffer->in_size_tb,
                    sizeof(uint8_t)
                    );
            if (!buffer->buffer_in) {
                buffer->read_step = 0;
                buffer->in_size_tb = 0;
                buffer->in_size_c = 0;
                retr.failure = true;
                retr.partial = true;
                retr.status = FAILURE_NOMEM;
                return retr;
            }
        }
        while (true) {
            struct msghdr msg_prefix = {0};
            struct iovec iov_prefix[1];
            iov_prefix[0].iov_base = buffer->buffer_in + buffer->in_size_c;
            iov_prefix[0].iov_len = buffer->in_size_tb - buffer->in_size_c;
            msg_prefix.msg_iov = iov_prefix;
            msg_prefix.msg_iovlen = 1;
            msg_prefix.msg_control = NULL;
            msg_prefix.msg_controllen = 0;
            ssize_t rsize = recvmsg(*uds_fd, &msg_prefix, 0);
            if (rsize < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (buffer->in_size_tb == buffer->in_size_c) {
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
                    oritlsf_free(pool, (void **)&buffer->buffer_in);
                    buffer->read_step = 0;
                    buffer->in_size_tb = 0;
                    buffer->in_size_c = 0;
                    retr.failure = true;
                    retr.partial = true;
                    retr.status = FAILURE;
                    break;
                }
            }
            if (rsize > 0) {
                buffer->in_size_c += rsize;
            }
            if (rsize == 0) {
                oritlsf_free(pool, (void **)&buffer->buffer_in);
                buffer->read_step = 0;
                buffer->in_size_tb = 0;
                buffer->in_size_c = 0;
                retr.failure = true;
                retr.partial = true;
                retr.status = FAILURE;
                break;
            }
            if (buffer->in_size_tb == buffer->in_size_c) {
                retr.failure = false;
                retr.partial = false;
                retr.status = SUCCESS;
                break;
            }
        }
        if (!retr.failure) {
            if (!retr.partial) {
                uint32_t total_ipc_payload_len_be;
                memcpy(&total_ipc_payload_len_be, buffer->buffer_in, buffer->in_size_tb);
                uint32_t total_ipc_payload_len = be32toh(total_ipc_payload_len_be);
                const size_t min_size = AES_TAG_BYTES +
                    sizeof(uint32_t) +
                    IPC_VERSION_BYTES +
                    sizeof(uint8_t) +
                    sizeof(uint8_t) +
                    sizeof(uint8_t);
                if (total_ipc_payload_len < (uint32_t)min_size) {
                    oritlsf_free(pool, (void **)&buffer->buffer_in);
                    buffer->read_step = 0;
                    buffer->in_size_tb = 0;
                    buffer->in_size_c = 0;
                    retr.failure = true;
                    retr.partial = true;
                    retr.status = FAILURE;
                    return retr;
                } else if (total_ipc_payload_len > (uint32_t)IPC_MAX_PACKET_SIZE) {
                    oritlsf_free(pool, (void **)&buffer->buffer_in);
                    buffer->read_step = 0;
                    buffer->in_size_tb = 0;
                    buffer->in_size_c = 0;
                    retr.failure = true;
                    retr.partial = true;
                    retr.status = FAILURE;
                    return retr;
                }
                oritlsf_free(pool, (void **)&buffer->buffer_in);
                buffer->read_step = 1;
                buffer->in_size_tb = 0;
                buffer->in_size_c = 0;
                buffer->in_size_tb = (ssize_t)total_ipc_payload_len;
                buffer->buffer_in = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
                        pool,
                        buffer->in_size_tb,
                        sizeof(uint8_t)
                        );
                if (!buffer->buffer_in) {
                    buffer->read_step = 0;
                    buffer->in_size_tb = 0;
                    buffer->in_size_c = 0;
                    retr.failure = true;
                    retr.partial = true;
                    retr.status = FAILURE_NOMEM;
                    return retr;
                }
            }
        }
    }
    if (buffer->read_step == 1) {
        if (buffer->in_size_tb == 0) {
            oritlsf_free(pool, (void **)&buffer->buffer_in);
            buffer->read_step = 0;
            buffer->in_size_tb = 0;
            buffer->in_size_c = 0;
            retr.failure = true;
            retr.partial = true;
            retr.status = FAILURE;
            return retr;
        }
        while (true) {
            struct msghdr msg_payload = {0};
            struct iovec iov_payload[1];
            iov_payload[0].iov_base = buffer->buffer_in + buffer->in_size_c;
            iov_payload[0].iov_len = buffer->in_size_tb - buffer->in_size_c;
            msg_payload.msg_iov = iov_payload;
            msg_payload.msg_iovlen = 1;
            msg_payload.msg_control = NULL;
            msg_payload.msg_controllen = 0;
            ssize_t rsize = recvmsg(*uds_fd, &msg_payload, 0);
            if (rsize < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (buffer->in_size_tb == buffer->in_size_c) {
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
                    oritlsf_free(pool, (void **)&buffer->buffer_in);
                    buffer->read_step = 0;
                    buffer->in_size_tb = 0;
                    buffer->in_size_c = 0;
                    retr.failure = true;
                    retr.partial = true;
                    retr.status = FAILURE;
                    break;
                }
            }
            if (rsize > 0) {
                buffer->in_size_c += rsize;
            }
            if (rsize == 0) {
                oritlsf_free(pool, (void **)&buffer->buffer_in);
                buffer->read_step = 0;
                buffer->in_size_tb = 0;
                buffer->in_size_c = 0;
                retr.failure = true;
                retr.partial = true;
                retr.status = FAILURE;
                break;
            }
            if (buffer->in_size_tb == buffer->in_size_c) {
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
