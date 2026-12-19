#include <float.h>

status_t cow_disconnect_start(worker_context_t *worker_ctx, cow_c_session_t *session) {
    orilink_identity_t *identity = session->identity;
    orilink_security_t *security = session->security;
    uint64_t_status_t now = get_monotonic_time_ns(worker_ctx->label);
    if (now.status != SUCCESS) return FAILURE;
    session->disconnect.sent_try_count++;
    session->disconnect.sent_time = now.r_uint64_t;
    orilink_protocol_t_status_t cmd = orilink_prepare_cmd_disconnect(
        worker_ctx->label, &worker_ctx->oritlsf_pool, 0x01,
        identity->remote_wot, identity->remote_index, identity->remote_session_index,
        identity->local_wot, identity->local_index, identity->local_session_index,
        identity->id_connection, identity->local_id, identity->remote_id);
    if (cmd.status != SUCCESS) return FAILURE;
    uint32_t disconnect_ctr = 0;
    session->disconnect.udp_data = create_orilink_raw_protocol_packet(
        worker_ctx->label, &worker_ctx->oritlsf_pool, security->aes_key, security->mac_key,
        security->local_disconnect_nonce, &disconnect_ctr, cmd.r_orilink_protocol_t);
    CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &cmd.r_orilink_protocol_t);
    if (!session->disconnect.udp_data || session->disconnect.udp_data->status != SUCCESS) return FAILURE;
    if (worker_master_udp_data_send_ipc(worker_ctx->label, worker_ctx,
            identity->local_wot, identity->local_index, identity->local_session_index,
            (uint8_t)ORILINK_DISCONNECT, session->disconnect.sent_try_count,
            &identity->remote_addr, &session->disconnect) != SUCCESS) {
        return FAILURE;
    }
    session->disconnect.retry_timer_id.delay_us = retry_interval_with_jitter_us(session->retry->value_prediction);
    if (oritw_add_event(worker_ctx->label, &worker_ctx->oritlsf_pool, &worker_ctx->async,
                &worker_ctx->timer, &session->disconnect.retry_timer_id) != SUCCESS) {
        return FAILURE;
    }
    orilink_ab_queue_t *entry = orilink_find_ab_queue(worker_ctx->orilink_ab_queue_head, &identity->remote_addr);
    const double rtt_sample = session->rtt->value_prediction;
    if (entry && rtt_sample > 0.0 && rtt_sample != (double)DBL_MAX) {
        entry->metrics->rtt = rtt_sample;
        calculate_oricle_double(worker_ctx->label, &worker_ctx->oritlsf_pool, "[RTT AB]",
                entry->rtt, entry->metrics->rtt, ((double)MAX_RTT_SEC * (double)1e9 * (double)2));
        status_t broadcast_status = SUCCESS;
        for (uint8_t dst_index = 0; dst_index < MAX_LOGIC_WORKERS; dst_index++) {
            if (dst_index == *worker_ctx->index) continue;
            if (worker_master_logic_logic_listab(worker_ctx, dst_index, LOP_EDIT, &entry->remote_addr,
                        entry->metrics, entry->id_connection) != SUCCESS) broadcast_status = FAILURE;
        }
        if (broadcast_status != SUCCESS) {
            LOG_ERROR("%sGagal menyiarkan rtt AB.", worker_ctx->label);
        } else {
            const ipc_logic_master_listab_t snapshot = { .session_index = 0xff, .operation_type = LOP_EDIT, .id_connection = entry->id_connection, .remote_addr = entry->remote_addr, .try_count = entry->metrics->try_count, .rtt = entry->metrics->rtt };
            if (worker_master_logic_master_listab(worker_ctx, &snapshot) != SUCCESS) {
                LOG_ERROR("%sFailed to send LISTAB snapshot to master.", worker_ctx->label);
            }
        }
    }
    return SUCCESS;
}

status_t handle_workers_ipc_udp_data_cow_disconnect(worker_context_t *worker_ctx, ipc_protocol_t* received_protocol, sio_c_session_t *session, orilink_identity_t *identity, orilink_security_t *security, struct sockaddr_in6 *remote_addr, orilink_raw_protocol_t *oudp_datao) {
    status_t cmac = orilink_check_mac(worker_ctx->label, security->mac_key, oudp_datao);
    if (cmac != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        return FAILURE;
    }
    uint32_t fin_ctr = 0;
    status_t rhd = orilink_read_header(worker_ctx->label, &worker_ctx->oritlsf_pool, security->mac_key, security->remote_disconnect_nonce, &fin_ctr, oudp_datao);
    if (rhd != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        return FAILURE;
    }
    orilink_protocol_t_status_t deserialized = orilink_deserialize(worker_ctx->label, &worker_ctx->oritlsf_pool,
            security->aes_key, security->remote_disconnect_nonce, &fin_ctr,
            (uint8_t *)oudp_datao->recv_buffer, oudp_datao->n);
    if (deserialized.status != SUCCESS) {
        LOG_ERROR("%sorilink_deserialize gagal dengan status %d.", worker_ctx->label, deserialized.status);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        return FAILURE;
    }
    CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
    orilink_protocol_t *received = deserialized.r_orilink_protocol_t;
    orilink_disconnect_t *odisconnect = received->payload.orilink_disconnect;
    if (identity->local_id != odisconnect->remote_id || identity->remote_id != odisconnect->local_id) {
        LOG_ERROR("%sId berbeda pada DISCONNECT: paket local %llu remote %llu, sesi local %llu remote %llu.",
                worker_ctx->label,
                (unsigned long long)odisconnect->local_id, (unsigned long long)odisconnect->remote_id,
                (unsigned long long)identity->local_id, (unsigned long long)identity->remote_id);
    }
    session->disconnect_ack.ack_sent_try_count++;
    orilink_protocol_t_status_t ack = orilink_prepare_cmd_disconnect_ack(
        worker_ctx->label, &worker_ctx->oritlsf_pool, 0x01,
        identity->remote_wot, identity->remote_index, identity->remote_session_index,
        identity->local_wot, identity->local_index, identity->local_session_index,
        identity->id_connection, identity->local_id, identity->remote_id);
    if (ack.status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received);
        return FAILURE;
    }
    uint32_t ack_ctr = 0;
    session->disconnect_ack.udp_data = create_orilink_raw_protocol_packet(
        worker_ctx->label, &worker_ctx->oritlsf_pool, security->aes_key, security->mac_key,
        security->local_disconnect_nonce, &ack_ctr, ack.r_orilink_protocol_t);
    CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &ack.r_orilink_protocol_t);
    if (!session->disconnect_ack.udp_data || session->disconnect_ack.udp_data->status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received);
        return FAILURE;
    }
    if (worker_master_udp_data_ack_send_ipc(worker_ctx->label, worker_ctx,
            identity->local_wot, identity->local_index, identity->local_session_index,
            (uint8_t)ORILINK_DISCONNECT_ACK, session->disconnect_ack.ack_sent_try_count,
            remote_addr, &session->disconnect_ack) != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received);
        return FAILURE;
    }
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received);
    if (worker_master_disconnect(worker_ctx, identity->local_session_index,
                session->disconnect_ack.ack_sent_try_count, (double)0) != SUCCESS) {
        return FAILURE;
    }
    worker_type_t c_wot = identity->local_wot;
    uint8_t c_index = identity->local_index;
    uint8_t c_session_index = identity->local_session_index;
    cleanup_sio_session(worker_ctx, session);
    return setup_sio_session(worker_ctx, session, c_wot, c_index, c_session_index);
}
