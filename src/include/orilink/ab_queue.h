#ifndef ORILINK_AB_QUEUE_H
#define ORILINK_AB_QUEUE_H

#include "log.h"
#include "orilink/protocol.h"

static inline void orilink_add_tail_ab_queue_internal(
        orilink_ab_queue_t **head,
        orilink_ab_queue_t **tail,
        orilink_ab_queue_t *node
        )
{
    node->next = NULL;
    node->prev = *tail;
    if (*tail) {
        (*tail)->next = node;
    } else {
        *head = node;
    }
    *tail = node;
}

static inline status_t orilink_add_tail_ab_queue(
        const char *label,
        oritlsf_pool_t *pool,
        const struct sockaddr_in6 *remote_addr,
        orilink_ab_queue_t **head,
        orilink_ab_queue_t **tail
        )
{
    orilink_ab_queue_t *node = (orilink_ab_queue_t *)oritlsf_calloc(
            __FILE__, __LINE__, pool, 1, sizeof(orilink_ab_queue_t));
    if (!node) {
        LOG_ERROR("%sFailed to allocate orilink_ab_queue_t.", label);
        return FAILURE;
    }
    node->metrics = oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(*node->metrics));
    if (!node->metrics) {
        LOG_ERROR("%sFailed to allocate AB node metrics.", label);
        oritlsf_free(pool, (void **)&node);
        return FAILURE;
    }
    node->rtt = oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(oricle_double_t));
    node->retry = oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(oricle_double_t));
    if (!node->rtt || !node->retry) {
        LOG_ERROR("%sFailed to allocate AB node estimator.", label);
        oritlsf_free(pool, (void **)&node->metrics);
        if (node->rtt) oritlsf_free(pool, (void **)&node->rtt);
        if (node->retry) oritlsf_free(pool, (void **)&node->retry);
        oritlsf_free(pool, (void **)&node);
        return FAILURE;
    }
    setup_oricle_double(node->rtt, (double)0);
    setup_oricle_double(node->retry, (double)0);
    node->id_connection = UINT64_MAX;
    node->cow_index = 0xff;
    node->cow_session_index = 0xff;
    node->remote_addr = *remote_addr;
    orilink_add_tail_ab_queue_internal(head, tail, node);
    return SUCCESS;
}

static inline orilink_ab_queue_t *orilink_find_ab_queue(
        orilink_ab_queue_t *head,
        const struct sockaddr_in6 *remote_addr
        )
{
    for (orilink_ab_queue_t *node = head; node; node = node->next) {
        const struct sockaddr_in6 *addr = &node->remote_addr;
        if (addr->sin6_family == remote_addr->sin6_family &&
            addr->sin6_port == remote_addr->sin6_port &&
            addr->sin6_scope_id == remote_addr->sin6_scope_id &&
            IN6_ARE_ADDR_EQUAL(&addr->sin6_addr, &remote_addr->sin6_addr)) {
            return node;
        }
    }
    return NULL;
}

static inline void orilink_unlink_ab_queue(
        orilink_ab_queue_t **head,
        orilink_ab_queue_t **tail,
        orilink_ab_queue_t *node
        )
{
    if (node->prev) {
        node->prev->next = node->next;
    } else {
        *head = node->next;
    }
    if (node->next) {
        node->next->prev = node->prev;
    } else {
        *tail = node->prev;
    }
    node->next = NULL;
    node->prev = NULL;
}

static inline orilink_ab_queue_t *orilink_pop_head_ab_queue(
        orilink_ab_queue_t **head,
        orilink_ab_queue_t **tail
        )
{
    orilink_ab_queue_t *node = *head;
    if (node) orilink_unlink_ab_queue(head, tail, node);
    return node;
}

static inline void orilink_free_ab_queue_node(oritlsf_pool_t *pool, orilink_ab_queue_t *node) {
    cleanup_oricle_double(pool, node->rtt);
    cleanup_oricle_double(pool, node->retry);
    oritlsf_free(pool, (void **)&node->rtt);
    oritlsf_free(pool, (void **)&node->retry);
    oritlsf_free(pool, (void **)&node->metrics);
    oritlsf_free(pool, (void **)&node);
}

static inline void orilink_cleanup_ab_queue(
        oritlsf_pool_t *pool,
        orilink_ab_queue_t **head,
        orilink_ab_queue_t **tail
        )
{
    orilink_ab_queue_t *node;
    while ((node = orilink_pop_head_ab_queue(head, tail)) != NULL) {
        orilink_free_ab_queue_node(pool, node);
    }
    *tail = NULL;
}

#endif
