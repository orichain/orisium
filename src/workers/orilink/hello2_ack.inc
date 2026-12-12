status_t handle_workers_ipc_udp_data_sio_hello2_ack(worker_context_t *worker_ctx, ipc_protocol_t* received_protocol, cow_c_session_t *session, orilink_identity_t *identity, orilink_security_t *security, struct sockaddr_in6 *remote_addr, orilink_raw_protocol_t *oudp_datao) {
    uint8_t l_inc_ctr = 0xFF;
    //======================================================================
    // + Security
    //======================================================================
    status_t cmac = orilink_check_mac(worker_ctx->label, security->mac_key, oudp_datao);
    if (cmac != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        return FAILURE;
    }
    //----------------------------------------------------------------------
    //print_hex("COW Receiving Hello2 Ack ", (uint8_t*)oudp_datao->recv_buffer, oudp_datao->n, 1);
    if (!session->hello2.sent) {
        LOG_ERROR("%sReceive Hello2_Ack But This Worker Session Is Never Sending Hello2.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        return FAILURE;
    }
    //----------------------------------------------------------------------
    if (session->hello2.ack_rcvd) {
        LOG_ERROR("%sHello2_Ack Received Already.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        return FAILURE;
    }
    //----------------------------------------------------------------------
    status_t rhd = orilink_read_header(worker_ctx->label, &worker_ctx->oritlsf_pool, security->mac_key, security->remote_nonce, &security->remote_ctr, oudp_datao);
    if (rhd != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        return FAILURE;
    }
    //======================================================================
    orilink_protocol_t_status_t deserialized_oudp_datao = orilink_deserialize(worker_ctx->label, &worker_ctx->oritlsf_pool,
                                                                              security->aes_key, security->remote_nonce, &security->remote_ctr,
                                                                              (uint8_t*)oudp_datao->recv_buffer, oudp_datao->n
                                                                              );
    if (deserialized_oudp_datao.status != SUCCESS) {
        LOG_ERROR("%sorilink_deserialize gagal dengan status %d.", worker_ctx->label, deserialized_oudp_datao.status);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        return FAILURE;
    } else {
        LOG_DEBUG("%sorilink_deserialize BERHASIL.", worker_ctx->label);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
    }
    orilink_protocol_t *received_orilink_protocol = deserialized_oudp_datao.r_orilink_protocol_t;
    orilink_hello2_ack_t *ohello2_ack = received_orilink_protocol->payload.orilink_hello2_ack;
    uint64_t local_id = ohello2_ack->remote_id;
    //======================================================================
    // + Security
    //======================================================================
    if (local_id != identity->local_id) {
        LOG_ERROR("%sReceive Different Id Between Hello2_Ack And Hello2.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //======================================================================
    uint8_t kem_ciphertext[KEM_CIPHERTEXT_BYTES / 2];
    memcpy(kem_ciphertext, ohello2_ack->ciphertext1, KEM_CIPHERTEXT_BYTES / 2);
    //======================================================================
    uint64_t_status_t current_time = get_monotonic_time_ns(worker_ctx->label);
    if (current_time.status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    session->hello3.sent_try_count++;
    session->hello3.sent_time = current_time.r_uint64_t;
    //======================================================================
    l_inc_ctr = 0x01;
    orilink_protocol_t_status_t orilink_cmd_result = orilink_prepare_cmd_hello3(
        worker_ctx->label,
        &worker_ctx->oritlsf_pool,
        l_inc_ctr,
        identity->remote_wot,
        identity->remote_index,
        identity->remote_session_index,
        identity->local_wot,
        identity->local_index,
        identity->local_session_index,
        identity->id_connection,
        identity->local_id,
        session->hello3.sent_try_count
    );
    if (orilink_cmd_result.status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    session->hello3.udp_data = create_orilink_raw_protocol_packet(
        worker_ctx->label,
        &worker_ctx->oritlsf_pool,
        security->aes_key,
        security->mac_key,
        security->local_nonce,
        &security->local_ctr,
        orilink_cmd_result.r_orilink_protocol_t
    );
    CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &orilink_cmd_result.r_orilink_protocol_t);
    if (session->hello3.udp_data->status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    if (worker_master_udp_data_send_ipc(
        worker_ctx->label,
        worker_ctx,
        identity->local_wot,
        identity->local_index,
        identity->local_session_index,
        (uint8_t)ORILINK_HELLO3,
        session->hello3.sent_try_count,
        remote_addr,
        &session->hello3
    ) != SUCCESS
    )
    {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //======================================================================
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    //----------------------------------------------------------------------
    memcpy(&identity->remote_addr, remote_addr, sizeof(struct sockaddr_in6));
    memcpy(security->kem_ciphertext, kem_ciphertext, KEM_CIPHERTEXT_BYTES / 2);
    memset(kem_ciphertext, 0, KEM_CIPHERTEXT_BYTES / 2);
    CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
    //======================================================================
    //
    //----------------------------------------------------------------------
    if (session->hello2.sent_try_count > (uint8_t)0) {
        double try_count = (double)session->hello2.sent_try_count-(double)1;
        calculate_retry(worker_ctx, session, identity->local_wot, try_count);
    }
    //======================================================================
    session->hello2.ack_rcvd_time = current_time.r_uint64_t;
    uint64_t interval_ull = session->hello2.ack_rcvd_time - session->hello2.sent_time;
    double rtt_value = (double)interval_ull;
    calculate_rtt(worker_ctx, session, identity->local_wot, rtt_value);
#if !defined(LONGINTV_TEST)
    printf("%sRTT Hello-2 = %lf ms, Remote Ctr %u, Local Ctr %u\n", worker_ctx->label, session->rtt->value_prediction / 1e6, (unsigned int)session->security->remote_ctr, (unsigned int)session->security->local_ctr);
#endif
    //======================================================================
    session->hello2.ack_rcvd = true;
    cleanup_control_packet(worker_ctx, &session->hello2, false, true);
    //======================================================================
    session->hello3.sent = true;
    //======================================================================
    return SUCCESS;
}
