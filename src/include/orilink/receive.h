#ifndef ORILINK_RECEIVE_H
#define ORILINK_RECEIVE_H

#include "ipc/protocol.h"
#include "orilink/header.h"

static inline orilink_raw_protocol_t_status_t receive_orilink_raw_protocol_packet(
        const char *label,
        oritlsf_pool_t *pool,
        int *sock_fd,
        struct sockaddr *source_addr,
        socklen_t source_addr_len
        )
{
    orilink_raw_protocol_t_status_t result;
    result.status = FAILURE;
    result.r_orilink_raw_protocol_t = (orilink_raw_protocol_t *)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(orilink_raw_protocol_t));
    if (!result.r_orilink_raw_protocol_t) {
        result.status = FAILURE_NOMEM;
        return result;
    }
    uint8_t temp_buffer[ORILINK_MAX_PACKET_SIZE];
    ssize_t bytes_read_payload = recvfrom(
            *sock_fd,
            temp_buffer,
            ORILINK_MAX_PACKET_SIZE,
            MSG_TRUNC,
            source_addr, &source_addr_len
            );
    const size_t min_size = AES_TAG_BYTES +
        sizeof(uint32_t) +
        ORILINK_VERSION_BYTES +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +

        sizeof(uint64_t) +

        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t);
    if (bytes_read_payload < 0) {
        //======================================================================
        //--- Atomic Datagrams (All or Nothing)
        //======================================================================
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            oritlsf_free(pool, (void **)&result.r_orilink_raw_protocol_t);
            result.status = FAILURE_EAGNEWBLK;
            return result;
        } else {
            LOG_ERROR("%sreceive_orilink_raw_protocol_packet failed: %s", label, strerror(errno));
            oritlsf_free(pool, (void **)&result.r_orilink_raw_protocol_t);
            result.status = FAILURE;
            return result;
        }
    } else if (bytes_read_payload < (ssize_t)min_size) {
        LOG_ERROR("%sreceive_orilink_raw_protocol_packet received invalid size(min size) orilink packet.", label);
        oritlsf_free(pool, (void **)&result.r_orilink_raw_protocol_t);
        result.status = FAILURE_OOBUF;
        return result;
    } else if (bytes_read_payload > (ssize_t)ORILINK_MAX_PACKET_SIZE) {
        LOG_ERROR("%sreceive_orilink_raw_protocol_packet received invalid size(max size) orilink packet.", label);
        oritlsf_free(pool, (void **)&result.r_orilink_raw_protocol_t);
        result.status = FAILURE_OOBUF;
        return result;
    }
    result.r_orilink_raw_protocol_t->n = (uint16_t)bytes_read_payload;
    result.r_orilink_raw_protocol_t->recv_buffer = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__, pool, 1, bytes_read_payload);
    if (!result.r_orilink_raw_protocol_t->recv_buffer) {
        oritlsf_free(pool, (void **)&result.r_orilink_raw_protocol_t);
        result.status = FAILURE_NOMEM;
        return result;
    }
    memcpy(result.r_orilink_raw_protocol_t->recv_buffer, temp_buffer, bytes_read_payload);
    bytes_read_payload = (ssize_t)0;
    if (orilink_read_cleartext_header(label, result.r_orilink_raw_protocol_t) != SUCCESS) {
        if (result.r_orilink_raw_protocol_t) oritlsf_free(pool, (void **)&result.r_orilink_raw_protocol_t->recv_buffer);
        oritlsf_free(pool, (void **)&result.r_orilink_raw_protocol_t);
        result.status = FAILURE;
        return result;
    }
    result.status = SUCCESS;
    return result;
}

static inline status_t udp_data_to_orilink_raw_protocol_packet(const char *label, oritlsf_pool_t *pool, ipc_udp_data_t *iudp_datai, orilink_raw_protocol_t **poudp_datao) {
    if (!poudp_datao) {
        return FAILURE;
    }
    orilink_raw_protocol_t *oudp_datao = *poudp_datao;
    if (!oudp_datao) {
        *poudp_datao = NULL;
        return FAILURE;
    }
    oudp_datao->recv_buffer = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__, pool, 1, iudp_datai->len);
    if (!oudp_datao->recv_buffer) {
        *poudp_datao = NULL;
        return FAILURE_NOMEM;
    }
    memcpy(oudp_datao->recv_buffer, iudp_datai->data, iudp_datai->len);
    oudp_datao->n = iudp_datai->len;
    if (orilink_read_cleartext_header(label, oudp_datao) != SUCCESS) {
        if (oudp_datao) oritlsf_free(pool, (void **)&oudp_datao->recv_buffer);
        oritlsf_free(pool, (void **)poudp_datao);
        return FAILURE;
    }
    return SUCCESS;
}

#endif
