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
    node->remote_addr = *remote_addr;
    orilink_add_tail_ab_queue_internal(head, tail, node);
    return SUCCESS;
}

static inline orilink_ab_queue_t *orilink_pop_head_ab_queue(
        orilink_ab_queue_t **head,
        orilink_ab_queue_t **tail
        )
{
    orilink_ab_queue_t *node = *head;
    if (!node) return NULL;

    *head = node->next;
    if (*head) {
        (*head)->prev = NULL;
    } else {
        *tail = NULL;
    }
    node->next = NULL;
    node->prev = NULL;
    return node;
}

/* Address loading leaves the metric pointers unset. This releases the queue nodes. */
static inline void orilink_cleanup_ab_queue(
        oritlsf_pool_t *pool,
        orilink_ab_queue_t **head,
        orilink_ab_queue_t **tail
        )
{
    orilink_ab_queue_t *node;
    while ((node = orilink_pop_head_ab_queue(head, tail)) != NULL) {
        oritlsf_free(pool, (void **)&node);
    }
    *tail = NULL;
}

#endif
