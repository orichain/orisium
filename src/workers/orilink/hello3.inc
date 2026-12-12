status_t handle_workers_ipc_udp_data_cow_hello3(worker_context_t *worker_ctx, ipc_protocol_t* received_protocol, sio_c_session_t *session, orilink_identity_t *identity, orilink_security_t *security, struct sockaddr_in6 *remote_addr, orilink_raw_protocol_t *oudp_datao) {
    uint8_t l_inc_ctr = 0xFF;
    uint8_t trycount = oudp_datao->trycount;
    bool isretry = false;
    bool from_retry_timer = false;
    uint8_t tmp_local_nonce[AES_NONCE_BYTES];
    //======================================================================
    // + Security
    //======================================================================
    // Retry Initialization
    //======================================================================
    if (trycount != (uint8_t)1) {
        memcpy(tmp_local_nonce, security->local_nonce, AES_NONCE_BYTES);
        memset(security->local_nonce, 0, AES_NONCE_BYTES);
        memset(security->mac_key, 0, HASHES_BYTES);
    }
    //======================================================================
    status_t cmac = orilink_check_mac(worker_ctx->label, security->mac_key, oudp_datao);
    if (cmac != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        return FAILURE;
    }
    //----------------------------------------------------------------------
    //print_hex("SIO Receiving Hello3 ", (uint8_t*)oudp_datao->recv_buffer, oudp_datao->n, 1);
    if (trycount != (uint8_t)1) {
        if (trycount > (uint8_t)MAX_RETRY_CNT) {
            LOG_ERROR("%sHello3 Max Retry.", worker_ctx->label);
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
            return FAILURE_MAXTRY;
        }
        if (trycount <= session->hello3_ack.last_trycount) {
            LOG_ERROR("%sHello3 Try Count Invalid.", worker_ctx->label);
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
            return FAILURE_IVLDTRY;
        }
        isretry = true;
        from_retry_timer = false;
    }
    //----------------------------------------------------------------------
    session->hello3_ack.last_trycount = trycount;
    //======================================================================
    if (!isretry && !from_retry_timer) {
        if (!session->hello2_ack.ack_sent) {
            LOG_ERROR("%sReceive Hello2 But This Worker Session Is Never Sending Hello3_Ack.", worker_ctx->label);
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
            return FAILURE;
        }
    }
    //----------------------------------------------------------------------
    if (isretry) {
        if (session->hello3_ack.udp_data != NULL) {
            //print_hex("SIO Sending Hello3 Ack Retry Response ", session->hello3_ack.data, session->hello3_ack.len, 1);
            if (retry_control_packet_ack(
                worker_ctx,
                identity,
                security,
                &session->hello3_ack,
                ORILINK_HELLO3_ACK
            ) != SUCCESS
            )
            {
                CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
                return FAILURE;
            }
        }
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        //======================================================================
        memcpy(security->local_nonce, tmp_local_nonce, AES_NONCE_BYTES);
        memset(tmp_local_nonce, 0, AES_NONCE_BYTES);
        kdf(security->mac_key, HASHES_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"mac_key", 7);
        //----------------------------------------------------------------------
        return SUCCESS;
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
    orilink_hello3_t *ohello3 = received_orilink_protocol->payload.orilink_hello3;
    uint64_t remote_id = ohello3->local_id;
    //======================================================================
    // + Security
    //======================================================================
    if (remote_id != identity->remote_id) {
        LOG_ERROR("%sReceive Different Id Between Hello3 And Hello2_Ack.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //======================================================================
    uint8_t local_nonce[AES_NONCE_BYTES];
    if (generate_nonce(worker_ctx->label, local_nonce) != SUCCESS) {
        LOG_ERROR("%sFailed to generate_nonce.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //======================================================================
    cleanup_control_packet_ack(&worker_ctx->oritlsf_pool, &session->hello3_ack, false, true);
    uint64_t_status_t current_time = get_monotonic_time_ns(worker_ctx->label);
    if (current_time.status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //----------------------------------------------------------------------
    session->hello3_ack.ack_sent_try_count++;
    session->hello3_ack.ack_sent_time = current_time.r_uint64_t;
    //======================================================================
    l_inc_ctr = 0x01;
    orilink_protocol_t_status_t orilink_cmd_result = orilink_prepare_cmd_hello3_ack(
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
        identity->remote_id,
        local_nonce,
        security->kem_ciphertext,
        session->hello3_ack.ack_sent_try_count
    );
    if (orilink_cmd_result.status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    session->hello3_ack.udp_data = create_orilink_raw_protocol_packet(
        worker_ctx->label,
        &worker_ctx->oritlsf_pool,
        security->aes_key,
        security->mac_key,
        security->local_nonce,
        &security->local_ctr,
        orilink_cmd_result.r_orilink_protocol_t
    );
    CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &orilink_cmd_result.r_orilink_protocol_t);
    if (session->hello3_ack.udp_data->status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //print_hex("SIO Sending Hello3 Ack ", udp_data->data, udp_data->len, 1);
    if (worker_master_udp_data_ack_send_ipc(
        worker_ctx->label,
        worker_ctx,
        identity->local_wot,
        identity->local_index,
        identity->local_session_index,
        (uint8_t)ORILINK_HELLO3_ACK,
        session->hello3_ack.ack_sent_try_count,
        remote_addr,
        &session->hello3_ack
    ) != SUCCESS
    )
    {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //======================================================================
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
    //======================================================================
    memcpy(&identity->remote_addr, remote_addr, sizeof(struct sockaddr_in6));
    memcpy(security->local_nonce, local_nonce, AES_NONCE_BYTES);
    memset(local_nonce, 0, AES_NONCE_BYTES);
    //----------------------------------------------------------------------
    // Di Remote COW
    // 1. HELLO4 harus sudah pakai mac_key baru
    // 2. HELLO4 harus masih memakai aes_key lama
    //----------------------------------------------------------------------
    kdf(security->mac_key, HASHES_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"mac_key", 7);
    //======================================================================
    session->hello3_ack.rcvd_time = current_time.r_uint64_t;
    uint64_t interval_ull;
    uint8_t strycount;
    if (!session->hello3_ack.rcvd) {
        session->hello3_ack.rcvd = true;
        interval_ull = session->hello3_ack.rcvd_time - session->hello2_ack.ack_sent_time;
        session->hello3_ack.ack_sent_time = session->hello2_ack.ack_sent_time;
        strycount = session->hello2_ack.ack_sent_try_count;
    } else {
        interval_ull = session->hello3_ack.rcvd_time - session->hello3_ack.ack_sent_time;
        strycount = session->hello3_ack.ack_sent_try_count;
    }
    if (strycount > (uint8_t)0) {
        double try_count = (double)strycount-(double)1;
        calculate_retry(worker_ctx, session, identity->local_wot, try_count);
    }
    double rtt_value = (double)interval_ull;
    calculate_rtt(worker_ctx, session, identity->local_wot, rtt_value);
#if !defined(LONGINTV_TEST)
    printf("%sRTT Hello-2 Ack = %lf ms, Remote Ctr %u, Local Ctr %u\n", worker_ctx->label, session->rtt->value_prediction / 1e6, (unsigned int)session->security->remote_ctr, (unsigned int)session->security->local_ctr);
#endif
    //======================================================================
    session->hello3_ack.ack_sent = true;
    //======================================================================
    return SUCCESS;
}
