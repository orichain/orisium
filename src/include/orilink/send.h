#ifndef ORILINK_SEND_H
#define ORILINK_SEND_H

#include "orilink/serialize.h"

static inline p8zs_t *create_orilink_raw_protocol_packet(const char *label, oritlsf_pool_t *pool, uint8_t* key_aes, uint8_t* key_mac, uint8_t* nonce, uint32_t *ctr, const orilink_protocol_t* p) {
    if (!p) {
        return NULL;
    }
    p8zs_t *result = (p8zs_t *)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(p8zs_t));
    if (!result) {
        return NULL;
    }
    size_t_status_t psize = calculate_orilink_payload_size(label, p);
    if (psize.status != SUCCESS) {
        return NULL;
    }
    size_t total_required_size = psize.r_size_t;
    if (total_required_size > ORILINK_MAX_PACKET_SIZE) {
        LOG_ERROR("%sorilink_serialize error. Total_required_size: %d, ORILINK_MAX_PACKET_SIZE %d.", label, total_required_size, ORILINK_MAX_PACKET_SIZE);
        return NULL;
    }
    if (total_required_size == 0) {
        LOG_ERROR("%sCalculated required size is 0.", label);
        return NULL;
    }
    result->len = total_required_size;
    result->status = FAILURE;
    result->data = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__, pool, 1, result->len);
    if (!result->data) {
        return NULL;
    }
    ssize_t_status_t serialize_result = orilink_serialize(label, pool, key_aes, key_mac, nonce, ctr, p, &result->data, total_required_size);
    if (serialize_result.status != SUCCESS) {
        LOG_ERROR("%sError serializing ORILINK protocol: %d", label, serialize_result.status, p->type);
        if (result) oritlsf_free(pool, (void **)&result->data);
        oritlsf_free(pool, (void **)&result);
        return NULL;
    }
    if (result->len > ORILINK_MAX_PACKET_SIZE) {
        LOG_ERROR("%sError packet size %d ORILINK_MAX_PACKET_SIZE %d", label, result->len, ORILINK_MAX_PACKET_SIZE);
        if (result) oritlsf_free(pool, (void **)&result->data);
        oritlsf_free(pool, (void **)&result);
        return NULL;
    }
    LOG_DEBUG("%sTotal pesan untuk dikirim: %zu byte.", label, result->len);
    result->status = SUCCESS;
    return result;
}

static inline ssize_t_status_t send_orilink_raw_protocol_packet(const char *label, oritlsf_pool_t *pool, p8zs_t **pr, int *sock_fd, const struct sockaddr *dest_addr, socklen_t dest_addr_len) {
    ssize_t_status_t result;
    result.r_ssize_t = 0;
    result.status = FAILURE;
    if (!pr) {
        return result;
    }
    p8zs_t *r = *pr;
    if (!r) {
        *pr = NULL;
        return result;
    }
    do {
        result.r_ssize_t = sendto(*sock_fd, r->data, r->len, 0, dest_addr, dest_addr_len);
    } while (result.r_ssize_t == -1 && errno == EINTR);
    if (result.r_ssize_t == -1) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (*pr) oritlsf_free(pool, (void **)&((*pr)->data));
            oritlsf_free(pool, (void **)pr);
            result.status = SUCCESS;
            return result;
        }
        LOG_ERROR("%ssend_orilink_raw_protocol_packet sendto. %s", label, strerror(errno));
        if (*pr) oritlsf_free(pool, (void **)&((*pr)->data));
        oritlsf_free(pool, (void **)pr);
        result.status = FAILURE;
        return result;
    }
    if (result.r_ssize_t != (ssize_t)r->len) {
        LOG_ERROR("%ssend_orilink_raw_protocol_packet sendto partial write %zd from %zu byte!",
                label, result.r_ssize_t, r->len);
        if (*pr) oritlsf_free(pool, (void **)&((*pr)->data));
        oritlsf_free(pool, (void **)pr);
        result.status = FAILURE;
        return result;
    }
    if (*pr) oritlsf_free(pool, (void **)&((*pr)->data));
    oritlsf_free(pool, (void **)pr);
    result.status = SUCCESS;
    return result;
}

#endif
