status_t handle_workers_ipc_udp_data_sio_disconnect_ack(worker_context_t *worker_ctx, ipc_protocol_t* received_protocol, cow_c_session_t *session, orilink_identity_t *identity, orilink_security_t *security, struct sockaddr_in6 *remote_addr, orilink_raw_protocol_t *oudp_datao) {
    status_t cmac = orilink_check_mac(worker_ctx->label, security->mac_key, oudp_datao);
    if (cmac != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        return FAILURE;
    }
    uint32_t disconnect_ctr = 0;
    status_t rhd = orilink_read_header(worker_ctx->label, &worker_ctx->oritlsf_pool, security->mac_key, security->remote_disconnect_nonce, &disconnect_ctr, oudp_datao);
    if (rhd != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        return FAILURE;
    }
    orilink_protocol_t_status_t deserialized = orilink_deserialize(worker_ctx->label, &worker_ctx->oritlsf_pool,
            security->aes_key, security->remote_disconnect_nonce, &disconnect_ctr,
            (uint8_t *)oudp_datao->recv_buffer, oudp_datao->n);
    if (deserialized.status != SUCCESS) {
        LOG_ERROR("%sorilink_deserialize gagal dengan status %d.", worker_ctx->label, deserialized.status);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        return FAILURE;
    }
    CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
    orilink_protocol_t *received = deserialized.r_orilink_protocol_t;
    orilink_disconnect_ack_t *odisconnect_ack = received->payload.orilink_disconnect_ack;
    if (identity->local_id != odisconnect_ack->remote_id || identity->remote_id != odisconnect_ack->local_id) {
        LOG_ERROR("%sId berbeda pada DISCONNECT_ACK: paket local %llu remote %llu, sesi local %llu remote %llu.",
                worker_ctx->label,
                (unsigned long long)odisconnect_ack->local_id, (unsigned long long)odisconnect_ack->remote_id,
                (unsigned long long)identity->local_id, (unsigned long long)identity->remote_id);
    }
    if (session->disconnect.retry_timer_id.event) {
        oritw_remove_event(worker_ctx->label, &worker_ctx->oritlsf_pool, &worker_ctx->async,
                &worker_ctx->timer, &session->disconnect.retry_timer_id.event);
        session->disconnect.retry_timer_id.event = NULL;
    }
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received);
    const double disconnect_rtt = (session->rtt->value_prediction > 0.0 && session->rtt->value_prediction < 1e300)
            ? session->rtt->value_prediction : (double)0;
    if (worker_master_disconnect(worker_ctx, identity->local_session_index,
                session->disconnect.sent_try_count, disconnect_rtt) != SUCCESS) {
        return FAILURE;
    }
    worker_type_t c_wot = identity->local_wot;
    uint8_t c_index = identity->local_index;
    uint8_t c_session_index = identity->local_session_index;
    cleanup_cow_session(worker_ctx, session);
    return setup_cow_session(worker_ctx, session, c_wot, c_index, c_session_index);
}
