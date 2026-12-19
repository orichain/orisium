status_t handle_workers_ipc_udp_data_ack_cow(worker_context_t *worker_ctx, void **worker_sessions, ipc_protocol_t* received_protocol) {
    ipc_udp_data_ack_t *iudp_data_acki = received_protocol->payload.ipc_udp_data_ack;
    uint8_t index = received_protocol->index;
    uint8_t session_index = iudp_data_acki->session_index;
    cow_c_session_t *session = ((cow_c_session_t **)worker_sessions)[session_index];
    switch ((orilink_protocol_type_t)iudp_data_acki->orilink_protocol) {
        case ORILINK_HELLO1: {
            //======================================================================
            session->hello1.retry_timer_id.delay_us = retry_interval_with_jitter_us(session->retry->value_prediction);
            status_t chst = oritw_add_event(worker_ctx->label, &worker_ctx->oritlsf_pool, &worker_ctx->async, &worker_ctx->timer, &session->hello1.retry_timer_id);
            if (chst != SUCCESS) {
                CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                return FAILURE;
            }
            //======================================================================
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            break;
        }
        case ORILINK_HELLO2: {
            //======================================================================
            session->hello2.retry_timer_id.delay_us = retry_interval_with_jitter_us(session->retry->value_prediction);
            status_t chst = oritw_add_event(worker_ctx->label, &worker_ctx->oritlsf_pool, &worker_ctx->async, &worker_ctx->timer, &session->hello2.retry_timer_id);
            if (chst != SUCCESS) {
                CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                return FAILURE;
            }
            //======================================================================
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            break;
        }
        case ORILINK_HELLO3: {
            //======================================================================
            session->hello3.retry_timer_id.delay_us = retry_interval_with_jitter_us(session->retry->value_prediction);
            status_t chst = oritw_add_event(worker_ctx->label, &worker_ctx->oritlsf_pool, &worker_ctx->async, &worker_ctx->timer, &session->hello3.retry_timer_id);
            if (chst != SUCCESS) {
                CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                return FAILURE;
            }
            //======================================================================
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            break;
        }
        case ORILINK_HELLO4: {
            //======================================================================
            session->hello4.retry_timer_id.delay_us = retry_interval_with_jitter_us(session->retry->value_prediction);
            status_t chst = oritw_add_event(worker_ctx->label, &worker_ctx->oritlsf_pool, &worker_ctx->async, &worker_ctx->timer, &session->hello4.retry_timer_id);
            if (chst != SUCCESS) {
                CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                return FAILURE;
            }
            //======================================================================
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            break;
        }
        case ORILINK_DISCONNECT: {
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            break;
        }
        case ORILINK_HEARTBEAT: {
#if defined(ACCRCY_TEST)
            session->heartbeat.heartbeat_ack.ack_sent = false;
            session->heartbeat.heartbeat_openner_timer_id.delay_us = session->heartbeat.last_send_heartbeat_interval;
            status_t otmr = oritw_add_event(worker_ctx->label, &worker_ctx->oritlsf_pool, &worker_ctx->async, &worker_ctx->timer, &session->heartbeat.heartbeat_openner_timer_id);
            if (otmr != SUCCESS) {
                return FAILURE;
            }
#else
            session->heartbeat.heartbeat_ack.ack_sent = true;
#endif
            //======================================================================
            session->heartbeat.heartbeat.retry_timer_id.delay_us = retry_interval_with_jitter_us(session->retry->value_prediction);
            status_t chst = oritw_add_event(worker_ctx->label, &worker_ctx->oritlsf_pool, &worker_ctx->async, &worker_ctx->timer, &session->heartbeat.heartbeat.retry_timer_id);
            if (chst != SUCCESS) {
                CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                return FAILURE;
            }
            //======================================================================
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            break;
        }
        case ORILINK_HEARTBEAT_ACK: {
            if (iudp_data_acki->trycount == (uint8_t)1) {
                session->heartbeat.heartbeat_sender_timer_id.delay_us = session->heartbeat.heartbeat_interval;
                //======================================================================
                status_t chst = oritw_add_event(worker_ctx->label, &worker_ctx->oritlsf_pool, &worker_ctx->async, &worker_ctx->timer, &session->heartbeat.heartbeat_sender_timer_id);
                if (chst != SUCCESS) {
                    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                    return FAILURE;
                }
                //======================================================================
            }
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            break;
        }
        default:
            LOG_ERROR("%sUnknown ORILINK protocol type %d From Master To COW-%d[%d]. Ignoring.", worker_ctx->label, (orilink_protocol_type_t)iudp_data_acki->orilink_protocol, index, session_index);
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    }
    return SUCCESS;
}

status_t handle_workers_ipc_udp_data_ack_sio(worker_context_t *worker_ctx, void **worker_sessions, ipc_protocol_t* received_protocol) {
    ipc_udp_data_ack_t *iudp_data_acki = received_protocol->payload.ipc_udp_data_ack;
    uint8_t index = received_protocol->index;
    uint8_t session_index = iudp_data_acki->session_index;
    sio_c_session_t *session = ((sio_c_session_t **)worker_sessions)[session_index];
    switch ((orilink_protocol_type_t)iudp_data_acki->orilink_protocol) {
        case ORILINK_HELLO1_ACK: {
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            break;
        }
        case ORILINK_HELLO2_ACK: {
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            break;
        }
        case ORILINK_HELLO3_ACK: {
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            break;
        }
        case ORILINK_HELLO4_ACK: {
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            break;
        }
        case ORILINK_DISCONNECT_ACK: {
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            break;
        }
        case ORILINK_HEARTBEAT: {
#if defined(ACCRCY_TEST)
            session->heartbeat.heartbeat_ack.ack_sent = false;
            session->heartbeat.heartbeat_openner_timer_id.delay_us = session->heartbeat.last_send_heartbeat_interval;
            status_t otmr = oritw_add_event(worker_ctx->label, &worker_ctx->oritlsf_pool, &worker_ctx->async, &worker_ctx->timer, &session->heartbeat.heartbeat_openner_timer_id);
            if (otmr != SUCCESS) {
                return FAILURE;
            }
#else
            session->heartbeat.heartbeat_ack.ack_sent = true;
#endif
            //======================================================================
            session->heartbeat.heartbeat.retry_timer_id.delay_us = retry_interval_with_jitter_us(session->retry->value_prediction);
            status_t chst = oritw_add_event(worker_ctx->label, &worker_ctx->oritlsf_pool, &worker_ctx->async, &worker_ctx->timer, &session->heartbeat.heartbeat.retry_timer_id);
            if (chst != SUCCESS) {
                CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                return FAILURE;
            }
            //======================================================================
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            break;
        }
        case ORILINK_HEARTBEAT_ACK: {
            if (iudp_data_acki->trycount == (uint8_t)1) {
                session->heartbeat.heartbeat_sender_timer_id.delay_us = session->heartbeat.heartbeat_interval;
                //======================================================================
                status_t chst = oritw_add_event(worker_ctx->label, &worker_ctx->oritlsf_pool, &worker_ctx->async, &worker_ctx->timer, &session->heartbeat.heartbeat_sender_timer_id);
                if (chst != SUCCESS) {
                    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                    return FAILURE;
                }
                //======================================================================
            }
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            break;
        }
        default:
            LOG_ERROR("%sUnknown ORILINK protocol type %d From Master To SIO-%d[%d]. Ignoring.", worker_ctx->label, (orilink_protocol_type_t)iudp_data_acki->orilink_protocol, index, session_index);
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    }
    return SUCCESS;
}

status_t handle_workers_ipc_udp_data_ack(worker_context_t *worker_ctx, void **worker_sessions, ipc_raw_protocol_t_status_t *ircvdi) {
    worker_type_t rcvd_wot = UNKNOWN;
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(worker_ctx->label, &worker_ctx->oritlsf_pool,
                                                                  worker_ctx->aes_key, worker_ctx->remote_nonce, &worker_ctx->remote_ctr,
                                                                  (uint8_t*)ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
                                                                  );
    if (deserialized_ircvdi.status != SUCCESS) {
        LOG_ERROR("%sipc_deserialize gagal dengan status %d.", worker_ctx->label, deserialized_ircvdi.status);
        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return FAILURE;
    } else {
        rcvd_wot = ircvdi->r_ipc_raw_protocol_t->wot;
        LOG_DEBUG("%sipc_deserialize BERHASIL.", worker_ctx->label);
        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    }
    ipc_protocol_t *received_protocol = deserialized_ircvdi.r_ipc_protocol_t;
    switch (rcvd_wot) {
        //----------------------------------------------------------------------
        // UDP Data Ack For COW
        //----------------------------------------------------------------------
        case COW: {
            if (handle_workers_ipc_udp_data_ack_cow(worker_ctx, worker_sessions, received_protocol) != SUCCESS) {
                return FAILURE;
            }
            break;
        }
        //----------------------------------------------------------------------
        // UDP Data Ack For SIO
        //----------------------------------------------------------------------
        case SIO: {
            if (handle_workers_ipc_udp_data_ack_sio(worker_ctx, worker_sessions, received_protocol) != SUCCESS) {
                return FAILURE;
            }
            break;
        }
        //----------------------------------------------------------------------
        default:
            LOG_ERROR("%sUnknown Source. UDP Remote Worker %d. Ignoring.", worker_ctx->label, rcvd_wot);
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    }
    return SUCCESS;
}
