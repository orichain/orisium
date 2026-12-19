#ifndef WORKERS_CONTROL_PACKET_H
#define WORKERS_CONTROL_PACKET_H

#include "workers/context.h"

static inline void cleanup_control_packet(worker_context_t *ctx, packet_t *h, bool clean_state, bool clean_data) {
    if (clean_state) {
        h->sent = false;
        h->sent_time = (uint64_t)0;
        h->ack_rcvd_time = (uint64_t)0;
        h->ack_rcvd = false;
    }
    if (clean_data) {
        if (h->udp_data) oritlsf_free(&ctx->oritlsf_pool, (void **)&h->udp_data->data);
        oritlsf_free(&ctx->oritlsf_pool, (void **)&h->udp_data);
    }
    h->sent_try_count = 0x00;
    if (h->retry_timer_id.event) {
        oritw_remove_event(ctx->label, &ctx->oritlsf_pool, &ctx->async, &ctx->timer, &h->retry_timer_id.event);
        h->retry_timer_id.delay_us = 0.0;
        //----------------------------------------------------------------------
        // Reuse Old Id And Old Type
        //----------------------------------------------------------------------
        //h->retry_timer_id.event_type = TE_UNKNOWN;
        //h->retry_timer_id.id = 0ULL;
        //----------------------------------------------------------------------
    }
}

static inline void setup_control_packet(const char *label, uint8_t session_index, packet_t *h) {
    h->sent = false;
    h->sent_time = (uint64_t)0;
    h->ack_rcvd_time = (uint64_t)0;
    h->ack_rcvd = false;
    h->sent_try_count = 0x00;
    h->udp_data = NULL;
    generate_si_id(label, session_index, &h->retry_timer_id.id);
    h->retry_timer_id.delay_us = 0.0;
    h->retry_timer_id.event_type = TE_GENERAL;
    h->retry_timer_id.event = NULL;
}

static inline void cleanup_control_packet_ack(oritlsf_pool_t *pool, packet_ack_t *h, bool clean_state, bool clean_data) {
    if (clean_state) {
        h->rcvd = false;
        h->rcvd_time = (uint64_t)0;
        h->ack_sent_time = (uint64_t)0;
        h->ack_sent = false;
    }
    //----------------------------------------------------------------------
    if (clean_data) {
        if (h->udp_data) oritlsf_free(pool, (void **)&h->udp_data->data);
        oritlsf_free(pool, (void **)&h->udp_data);
    }
    h->ack_sent_try_count = 0x00;
    h->last_trycount = (uint8_t)0;
}

static inline void setup_control_packet_ack(packet_ack_t *h) {
    h->rcvd = false;
    h->rcvd_time = (uint64_t)0;
    h->ack_sent_time = (uint64_t)0;
    h->ack_sent = false;
    h->ack_sent_try_count = 0x00;
    h->udp_data = NULL;
    h->last_trycount = (uint8_t)0;
}

#endif
