#ifndef IPC_QUEUE_H
#define IPC_QUEUE_H

#include "ipc/protocol.h"
#include "log.h"
#include <errno.h>
#include <string.h>

static inline status_t ipc_add_tail_protocol_queue_internal(
        ipc_protocol_queue_t **head,
        ipc_protocol_queue_t **tail,
        ipc_protocol_queue_t *new_queue
        )
{
    new_queue->next = NULL;
    new_queue->prev = *tail;
    if (*tail) {
        (*tail)->next = new_queue;
    } else {
        *head = new_queue;
    }
    *tail = new_queue;
    return SUCCESS;
}

static inline status_t ipc_add_tail_protocol_queue(
        const char *label,
        oritlsf_pool_t *pool,
        worker_type_t wot,
        uint8_t index,
        int *uds_fd,
        et_buffer_t *buffer,
        ipc_protocol_t *p,
        ipc_protocol_queue_t **head,
        ipc_protocol_queue_t **tail
        )
{
    ipc_protocol_queue_t *new_queue = (ipc_protocol_queue_t *)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_protocol_queue_t));
    if (!new_queue) {
        LOG_ERROR("%sFailed to allocate ipc_protocol_queue_t buffer. %s", label, strerror(errno));
        return FAILURE;
    }
    new_queue->wot = wot;
    new_queue->index = index;
    new_queue->uds_fd = uds_fd;
    new_queue->buffer = buffer;
    new_queue->p = p;
    return ipc_add_tail_protocol_queue_internal(head, tail, new_queue);
}

static inline status_t ipc_add_head_protocol_queue_internal(
        ipc_protocol_queue_t **head,
        ipc_protocol_queue_t **tail,
        ipc_protocol_queue_t *new_queue
        )
{
    new_queue->prev = NULL;
    new_queue->next = *head;
    if (*head) {
        (*head)->prev = new_queue;
    } else {
        *tail = new_queue;
    }
    *head = new_queue;
    return SUCCESS;
}

static inline status_t ipc_add_head_protocol_queue(
        const char *label,
        oritlsf_pool_t *pool,
        worker_type_t wot,
        uint8_t index,
        int *uds_fd,
        et_buffer_t *buffer,
        ipc_protocol_t *p,
        ipc_protocol_queue_t **head,
        ipc_protocol_queue_t **tail
        )
{
    ipc_protocol_queue_t *new_queue = (ipc_protocol_queue_t *)oritlsf_calloc(__FILE__, __LINE__, pool, 1, sizeof(ipc_protocol_queue_t));
    if (!new_queue) {
        LOG_ERROR("%sFailed to allocate ipc_protocol_queue_t buffer. %s", label, strerror(errno));
        return FAILURE;
    }
    new_queue->wot = wot;
    new_queue->index = index;
    new_queue->uds_fd = uds_fd;
    new_queue->buffer = buffer;
    new_queue->p = p;
    return ipc_add_head_protocol_queue_internal(head, tail, new_queue);
}

static inline status_t ipc_insert_before_protocol_queue(
        ipc_protocol_queue_t **head,
        ipc_protocol_queue_t **tail,
        ipc_protocol_queue_t *pos,
        ipc_protocol_queue_t *new_queue
        )
{
    if (!pos) {
        ipc_add_tail_protocol_queue_internal(head, tail, new_queue);
        return SUCCESS;
    }
    new_queue->next = pos;
    new_queue->prev = pos->prev;
    if (pos->prev) {
        pos->prev->next = new_queue;
    } else {
        *head = new_queue;
    }
    pos->prev = new_queue;
    return SUCCESS;
}

static inline status_t ipc_insert_after_protocol_queue(
        ipc_protocol_queue_t **head,
        ipc_protocol_queue_t **tail,
        ipc_protocol_queue_t *pos,
        ipc_protocol_queue_t *new_queue
        )
{
    if (!pos) {
        ipc_add_head_protocol_queue_internal(head, tail, new_queue);
        return SUCCESS;
    }
    new_queue->prev = pos;
    new_queue->next = pos->next;
    if (pos->next) {
        pos->next->prev = new_queue;
    } else {
        *tail = new_queue;
    }
    pos->next = new_queue;
    return SUCCESS;
}

/* A detached node owns its packet. Its descriptor and buffer are borrowed. */
static inline void ipc_free_protocol_queue_node(oritlsf_pool_t *pool, ipc_protocol_queue_t **node) {
    if (!node || !*node) return;
    CLOSE_IPC_PROTOCOL(pool, &(*node)->p);
    oritlsf_free(pool, (void **)node);
}

static inline void ipc_remove_protocol_queue(
        oritlsf_pool_t *pool,
        ipc_protocol_queue_t **head,
        ipc_protocol_queue_t **tail,
        ipc_protocol_queue_t *queue
        )
{
    if (!queue) return;
    if (queue->prev)
        queue->prev->next = queue->next;
    else
        *head = queue->next;

    if (queue->next)
        queue->next->prev = queue->prev;
    else
        *tail = queue->prev;
    queue->next = NULL;
    queue->prev = NULL;
    ipc_free_protocol_queue_node(pool, &queue);
}

static inline ipc_protocol_queue_t *ipc_pop_head_protocol_queue(
        ipc_protocol_queue_t **head,
        ipc_protocol_queue_t **tail
        )
{
    if (!(*head)) {
        return NULL;
    }
    ipc_protocol_queue_t *pqueue = *head;
    *head = pqueue->next;
    if (*head)
        (*head)->prev = NULL;
    else
        *tail = NULL;
    pqueue->next = pqueue->prev = NULL;
    return pqueue;
}

static inline ipc_protocol_queue_t *ipc_pop_tail_protocol_queue(
        ipc_protocol_queue_t **head,
        ipc_protocol_queue_t **tail
        )
{
    if (!(*tail)) {
        return NULL;
    }
    ipc_protocol_queue_t *pqueue = *tail;
    *tail = pqueue->prev;
    if (*tail)
        (*tail)->next = NULL;
    else
        *head = NULL;
    pqueue->next = pqueue->prev = NULL;
    return pqueue;
}

static inline void ipc_cleanup_protocol_queue(
        oritlsf_pool_t *pool,
        ipc_protocol_queue_t **head,
        ipc_protocol_queue_t **tail
        )
{
    ipc_protocol_queue_t *node;
    while ((node = ipc_pop_head_protocol_queue(head, tail)) != NULL) {
        ipc_free_protocol_queue_node(pool, &node);
    }
    *tail = NULL;
}

#endif
