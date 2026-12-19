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
    if (orilink_disconnect_ids_crypt(worker_ctx->label, &worker_ctx->oritlsf_pool, security->aes_key,
                security->local_disconnect_nonce,
                &cmd.r_orilink_protocol_t->payload.orilink_disconnect->local_id,
                &cmd.r_orilink_protocol_t->payload.orilink_disconnect->remote_id) != SUCCESS) {
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &cmd.r_orilink_protocol_t);
        return FAILURE;
    }
    session->disconnect.udp_data = create_orilink_raw_protocol_packet(
        worker_ctx->label, &worker_ctx->oritlsf_pool, security->aes_key, security->mac_key,
        security->local_nonce, &security->local_ctr, cmd.r_orilink_protocol_t);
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
    return SUCCESS;
}

status_t handle_workers_ipc_udp_data_cow_disconnect(worker_context_t *worker_ctx, ipc_protocol_t* received_protocol, sio_c_session_t *session, orilink_identity_t *identity, orilink_security_t *security, struct sockaddr_in6 *remote_addr, orilink_raw_protocol_t *oudp_datao) {
    status_t cmac = orilink_check_mac(worker_ctx->label, security->mac_key, oudp_datao);
    if (cmac != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        return FAILURE;
    }
    orilink_protocol_t_status_t deserialized = orilink_deserialize(worker_ctx->label, &worker_ctx->oritlsf_pool,
            security->aes_key, security->remote_nonce, &security->remote_ctr,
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
    if (orilink_disconnect_ids_crypt(worker_ctx->label, &worker_ctx->oritlsf_pool, security->aes_key,
                security->remote_disconnect_nonce,
                &odisconnect->local_id, &odisconnect->remote_id) != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received);
        return FAILURE;
    }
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
    if (orilink_disconnect_ids_crypt(worker_ctx->label, &worker_ctx->oritlsf_pool, security->aes_key,
                security->local_disconnect_nonce,
                &ack.r_orilink_protocol_t->payload.orilink_disconnect_ack->local_id,
                &ack.r_orilink_protocol_t->payload.orilink_disconnect_ack->remote_id) != SUCCESS) {
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &ack.r_orilink_protocol_t);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received);
        return FAILURE;
    }
    session->disconnect_ack.udp_data = create_orilink_raw_protocol_packet(
        worker_ctx->label, &worker_ctx->oritlsf_pool, security->aes_key, security->mac_key,
        security->local_nonce, &security->local_ctr, ack.r_orilink_protocol_t);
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
    if (worker_master_info(worker_ctx, identity->local_session_index, IT_DISCONNECT) != SUCCESS) {
        return FAILURE;
    }
    worker_type_t c_wot = identity->local_wot;
    uint8_t c_index = identity->local_index;
    uint8_t c_session_index = identity->local_session_index;
    cleanup_sio_session(worker_ctx, session);
    return setup_sio_session(worker_ctx, session, c_wot, c_index, c_session_index);
}
