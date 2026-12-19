status_t handle_workers_ipc_udp_data_cow_hello4(worker_context_t *worker_ctx, ipc_protocol_t* received_protocol, sio_c_session_t *session, orilink_identity_t *identity, orilink_security_t *security, struct sockaddr_in6 *remote_addr, orilink_raw_protocol_t *oudp_datao) {
    uint8_t l_inc_ctr = 0xFF;
    uint8_t trycount = oudp_datao->trycount;
    bool isretry = false;
    bool from_retry_timer = false;
    uint8_t aes_key[HASHES_BYTES];
    uint32_t remote_ctr = (uint32_t)0;
    uint32_t local_ctr = (uint32_t)0;
    uint8_t remote_nonce[AES_NONCE_BYTES];
    //======================================================================
    // + Security
    //======================================================================
    // Retry Initialization
    //======================================================================
    if (trycount != (uint8_t)1) {
        memcpy(aes_key, security->aes_key, HASHES_BYTES);
        memcpy(remote_nonce, security->remote_nonce, AES_NONCE_BYTES);
        remote_ctr = security->remote_ctr;
        local_ctr = security->local_ctr;
        memset(security->aes_key, 0, HASHES_BYTES);
        memset(security->remote_nonce, 0, AES_NONCE_BYTES);
        security->remote_ctr = (uint32_t)0;
        security->local_ctr = (uint32_t)0;
    }
    //======================================================================
    status_t cmac = orilink_check_mac(worker_ctx->label, security->mac_key, oudp_datao);
    if (cmac != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        return FAILURE;
    }
    //----------------------------------------------------------------------
    //print_hex("SIO Receiving Hello4 ", (uint8_t*)oudp_datao->recv_buffer, oudp_datao->n, 1);
    if (trycount != (uint8_t)1) {
        if (trycount > (uint8_t)MAX_RETRY_CNT) {
            LOG_ERROR("%sHello4 Max Retry.", worker_ctx->label);
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
            return FAILURE_MAXTRY;
        }
        if (trycount <= session->hello4_ack.last_trycount) {
            LOG_ERROR("%sHello4 Try Count Invalid.", worker_ctx->label);
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
            return FAILURE_IVLDTRY;
        }
        isretry = true;
        from_retry_timer = false;
    }
    //----------------------------------------------------------------------
    session->hello4_ack.last_trycount = trycount;
    //======================================================================
    if (!isretry && !from_retry_timer) {
        if (!session->hello3_ack.ack_sent) {
            LOG_ERROR("%sReceive Hello4 But This Worker Session Is Never Sending Hello3_Ack.", worker_ctx->label);
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
            return FAILURE;
        }
    }
    //----------------------------------------------------------------------
    if (isretry) {
        if (session->hello4_ack.udp_data != NULL) {
            //print_hex("SIO Sending Hello4 Ack Retry Response ", session->hello4_ack.data, session->hello4_ack.len, 1);
            if (retry_control_packet_ack(
                worker_ctx,
                identity,
                security,
                &session->hello4_ack,
                ORILINK_HELLO4_ACK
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
        memcpy(security->aes_key, aes_key, HASHES_BYTES);
        memcpy(security->remote_nonce, remote_nonce, AES_NONCE_BYTES);
        security->remote_ctr = remote_ctr;
        security->local_ctr = local_ctr;
        memset(aes_key, 0, HASHES_BYTES);
        memset(remote_nonce, 0, AES_NONCE_BYTES);
        remote_ctr = (uint32_t)0;
        local_ctr = (uint32_t)0;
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
    orilink_hello4_t *ohello4 = received_orilink_protocol->payload.orilink_hello4;
    //======================================================================
    // Ambil remote_nonce
    // Set remote_ctr = 0
    // Ambil encrypter wot+index
    // Ambil Mac
    // Cocokkan MAc
    // Decrypt wot dan index
    //======================================================================
    memcpy(remote_nonce, ohello4->encrypted_local_identity, AES_NONCE_BYTES);
    uint8_t encrypted_remote_identity_rcvd[
    sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t)
    ];
    memcpy(encrypted_remote_identity_rcvd, ohello4->encrypted_local_identity + AES_NONCE_BYTES, sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t));
    uint8_t data_mac[AES_TAG_BYTES];
    memcpy(data_mac, ohello4->encrypted_local_identity + AES_NONCE_BYTES + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t), AES_TAG_BYTES);
    //----------------------------------------------------------------------
    // Temporary Key
    //----------------------------------------------------------------------
    kdf(aes_key, HASHES_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"aes_key", 7);
    //----------------------------------------------------------------------
    // cek Mac
    //----------------------------------------------------------------------
    uint8_t encrypted_remote_identity_rcvd1[
    AES_NONCE_BYTES +
    sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t)
    ];
    memcpy(encrypted_remote_identity_rcvd1, ohello4->encrypted_local_identity, AES_NONCE_BYTES + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t));
    const size_t data_len_0 = AES_NONCE_BYTES + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t);
    if (compare_mac(
        security->mac_key,
        encrypted_remote_identity_rcvd1,
        data_len_0,
        data_mac
    ) != SUCCESS
    )
    {
        LOG_ERROR("%sORILINK Hello4 Mac mismatch!", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //----------------------------------------------------------------------
    // Decrypt
    //----------------------------------------------------------------------
    uint8_t decrypted_remote_identity_rcvd[
    sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t)
    ];
    const size_t data_len = sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t);
    if (encrypt_decrypt_256(
        worker_ctx->label,
        &worker_ctx->oritlsf_pool,
        aes_key,
        remote_nonce,
        &remote_ctr,
        encrypted_remote_identity_rcvd,
        decrypted_remote_identity_rcvd,
        data_len
    ) != SUCCESS
    )
    {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //======================================================================
    // + Security
    //======================================================================
    worker_type_t data_wot;
    memcpy((uint8_t *)&data_wot, decrypted_remote_identity_rcvd, sizeof(uint8_t));
    if (*(uint8_t *)&identity->remote_wot != *(uint8_t *)&data_wot) {
        LOG_ERROR("%sberbeda wot.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    uint8_t data_index;
    memcpy(&data_index, decrypted_remote_identity_rcvd + sizeof(uint8_t), sizeof(uint8_t));
    if (identity->remote_index != data_index) {
        LOG_ERROR("%sberbeda index.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    uint8_t data_session_index;
    memcpy(&data_session_index, decrypted_remote_identity_rcvd + sizeof(uint8_t) + sizeof(uint8_t), sizeof(uint8_t));
    if (identity->remote_session_index != data_session_index) {
        LOG_ERROR("%sberbeda session_index.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    uint64_t remote_id_be0;
    memcpy(&remote_id_be0, decrypted_remote_identity_rcvd + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t), sizeof(uint64_t));
    uint64_t remote_id = be64toh(remote_id_be0);
    if (remote_id != identity->remote_id) {
        LOG_ERROR("%sberbeda id.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //======================================================================
    uint8_t remote_identity[sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t)];
    uint8_t encrypted_remote_identity[sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t)];
    uint8_t encrypted_remote_identity1[sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t) + AES_TAG_BYTES];
    memcpy(
        remote_identity,
        (uint8_t *)&identity->remote_wot,
        sizeof(uint8_t)
    );
    memcpy(
        remote_identity + sizeof(uint8_t),
        (uint8_t *)&identity->remote_index,
        sizeof(uint8_t)
    );
    memcpy(
        remote_identity + sizeof(uint8_t) + sizeof(uint8_t),
        (uint8_t *)&identity->remote_session_index,
        sizeof(uint8_t)
    );
    uint64_t remote_id_be1 = htobe64(remote_id);
    memcpy(
        remote_identity + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t),
        &remote_id_be1,
        sizeof(uint64_t)
    );
    //======================================================================
    if (encrypt_decrypt_256(
        worker_ctx->label,
        &worker_ctx->oritlsf_pool,
        aes_key,
        security->local_nonce,
        &local_ctr,
        remote_identity,
        encrypted_remote_identity,
        data_len
    ) != SUCCESS
    )
    {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //======================================================================
    uint8_t mac1[AES_TAG_BYTES];
    const size_t data_4mac_len = sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t);
    calculate_mac(security->mac_key, encrypted_remote_identity, mac1, data_4mac_len);
    //======================================================================
    memcpy(encrypted_remote_identity1, encrypted_remote_identity, sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t));
    memcpy(encrypted_remote_identity1 + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t), mac1, AES_TAG_BYTES);
    //======================================================================
    uint8_t local_identity[sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t)];
    uint8_t encrypted_local_identity[sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t)];
    uint8_t encrypted_local_identity1[sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t) + AES_TAG_BYTES];
    memcpy(
        local_identity,
        (uint8_t *)&identity->local_wot,
        sizeof(uint8_t)
    );
    memcpy(
        local_identity + sizeof(uint8_t),
        (uint8_t *)&identity->local_index,
        sizeof(uint8_t)
    );
    memcpy(
        local_identity + sizeof(uint8_t) + sizeof(uint8_t),
        (uint8_t *)&identity->local_session_index,
        sizeof(uint8_t)
    );
    uint64_t local_id_be = htobe64(identity->local_id);
    memcpy(
        local_identity + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t),
        &local_id_be,
        sizeof(uint64_t)
    );
    //======================================================================
    if (encrypt_decrypt_256(
        worker_ctx->label,
        &worker_ctx->oritlsf_pool,
        aes_key,
        security->local_nonce,
        &local_ctr,
        local_identity,
        encrypted_local_identity,
        data_len
    ) != SUCCESS
    )
    {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //======================================================================
    uint8_t mac2[AES_TAG_BYTES];
    calculate_mac(security->mac_key, encrypted_local_identity, mac2, data_4mac_len);
    //======================================================================
    memcpy(encrypted_local_identity1, encrypted_local_identity, sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t));
    memcpy(encrypted_local_identity1 + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t), mac2, AES_TAG_BYTES);
    //======================================================================
    cleanup_control_packet_ack(&worker_ctx->oritlsf_pool, &session->hello4_ack, false, true);
    uint64_t_status_t current_time = get_monotonic_time_ns(worker_ctx->label);
    if (current_time.status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //----------------------------------------------------------------------
    session->hello4_ack.ack_sent_try_count++;
    session->hello4_ack.ack_sent_time = current_time.r_uint64_t;
    //======================================================================
    // Tanda tangan identitas AB untuk koneksi CCN_AB_TIMESYNC
    //======================================================================
    uint8_t ab_signature[SIGN_GENERATE_SIGNATURE_BBYTES];
    memset(ab_signature, 0, sizeof(ab_signature));
    if (worker_ctx->jabatan == AB) {
        uint8_t ab_auth_message[ORILINK_AB_AUTH_MESSAGE_SIZE];
        size_t ab_auth_len = orilink_ab_auth_message(ab_auth_message, security->kem_sharedsecret, identity->id_connection);
        nodekeys_t *own_keys = NULL;
        int nk_rc = nodekeys_keys_get_last(worker_ctx->label, &worker_ctx->oritlsf_pool, g_nodekeys_env, g_nodekeys_keys, &own_keys);
        if (nk_rc != MDB_SUCCESS || !own_keys) {
            LOG_ERROR("%sFailed to read nodekeys for AB signature.", worker_ctx->label);
            memset(ab_auth_message, 0, sizeof(ab_auth_message));
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
            return FAILURE;
        }
        size_t ab_signature_len = sizeof(ab_signature);
        if (SIGN_GENERATE_SIGNATURE(ab_signature, &ab_signature_len, ab_auth_message, ab_auth_len, own_keys->sgn_privatekey) != 0) {
            LOG_ERROR("%sFailed to sign AB handshake identity.", worker_ctx->label);
            memset(own_keys->sgn_privatekey, 0, SIGN_PRIVATEKEY_BYTES);
            memset(own_keys->kem_privatekey, 0, KEM_PRIVATEKEY_BYTES);
            oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&own_keys);
            memset(ab_auth_message, 0, sizeof(ab_auth_message));
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
            return FAILURE;
        }
        memset(own_keys->sgn_privatekey, 0, SIGN_PRIVATEKEY_BYTES);
        memset(own_keys->kem_privatekey, 0, KEM_PRIVATEKEY_BYTES);
        oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&own_keys);
        memset(ab_auth_message, 0, sizeof(ab_auth_message));
    }
    //======================================================================
    l_inc_ctr = 0x01;
    orilink_protocol_t_status_t orilink_cmd_result = orilink_prepare_cmd_hello4_ack(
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
        encrypted_remote_identity1,
        encrypted_local_identity1,
        ab_signature,
        session->hello4_ack.ack_sent_try_count
    );
    if (orilink_cmd_result.status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    session->hello4_ack.udp_data = create_orilink_raw_protocol_packet(
        worker_ctx->label,
        &worker_ctx->oritlsf_pool,
        security->aes_key,
        security->mac_key,
        security->local_nonce,
        &security->local_ctr,
        orilink_cmd_result.r_orilink_protocol_t
    );
    CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &orilink_cmd_result.r_orilink_protocol_t);
    if (session->hello4_ack.udp_data->status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //print_hex("SIO Sending Hello4 Ack ", udp_data->data, udp_data->len, 1);
    if (worker_master_udp_data_ack_send_ipc(
        worker_ctx->label,
        worker_ctx,
        identity->local_wot,
        identity->local_index,
        identity->local_session_index,
        (uint8_t)ORILINK_HELLO4_ACK,
        session->hello4_ack.ack_sent_try_count,
        remote_addr,
        &session->hello4_ack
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
    memcpy(security->aes_key, aes_key, HASHES_BYTES);
    memcpy(security->remote_nonce, remote_nonce, AES_NONCE_BYTES);
    security->remote_ctr = remote_ctr;
    security->local_ctr = local_ctr;
    memset(aes_key, 0, HASHES_BYTES);
    memset(remote_nonce, 0, AES_NONCE_BYTES);
    kdf(security->local_info_nonce, AES_NONCE_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"local_nonce_info", sizeof("local_nonce_info") - 1);
    kdf(security->remote_info_nonce, AES_NONCE_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"remote_nonce_info", sizeof("remote_nonce_info") - 1);
    security->local_info_ctr = security->local_ctr;
    security->remote_info_ctr = security->remote_ctr;
    kdf(security->local_data_req_nonce, AES_NONCE_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"local_nonce_data_req", sizeof("local_nonce_data_req") - 1);
    kdf(security->remote_data_req_nonce, AES_NONCE_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"remote_nonce_data_req", sizeof("remote_nonce_data_req") - 1);
    security->local_data_req_ctr = security->local_ctr;
    security->remote_data_req_ctr = security->remote_ctr;
    kdf(security->local_disconnect_nonce, AES_NONCE_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"remote_nonce_disconnect", sizeof("remote_nonce_disconnect") - 1);
    kdf(security->remote_disconnect_nonce, AES_NONCE_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"local_nonce_disconnect", sizeof("local_nonce_disconnect") - 1);
    for (uint16_t illp=0;illp<PARALLEL_DATA_WINDOW_SIZE;++illp) {
        int local_needed = snprintf(NULL, 0, "local_nonce_data_%d", illp);
        char local_info[local_needed + 1];
        snprintf(local_info, local_needed + 1, "local_nonce_data_%d", illp);
        int remote_needed = snprintf(NULL, 0, "remote_nonce_data_%d", illp);
        char remote_info[remote_needed + 1];
        snprintf(remote_info, remote_needed + 1, "remote_nonce_data_%d", illp);
        kdf(security->local_data_nonce[illp], AES_NONCE_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)local_info, local_needed);
        kdf(security->remote_data_nonce[illp], AES_NONCE_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)remote_info, remote_needed);
        security->local_data_ctr[illp] = security->local_ctr;
        security->remote_data_ctr[illp] = security->remote_ctr;
    }
    //======================================================================
    if (worker_master_info(worker_ctx, identity->local_session_index, IT_SECURE) != SUCCESS) {
        LOG_ERROR("%sFailed to send IT_SECURE to Master.", worker_ctx->label);
    }
    //======================================================================
    session->hello4_ack.rcvd_time = current_time.r_uint64_t;
    uint64_t interval_ull;
    uint8_t strycount;
    if (!session->hello4_ack.rcvd) {
        session->hello4_ack.rcvd = true;
        interval_ull = session->hello4_ack.rcvd_time - session->hello3_ack.ack_sent_time;
        session->hello4_ack.ack_sent_time = session->hello3_ack.ack_sent_time;
        strycount = session->hello3_ack.ack_sent_try_count;
    } else {
        interval_ull = session->hello4_ack.rcvd_time - session->hello4_ack.ack_sent_time;
        strycount = session->hello4_ack.ack_sent_try_count;
    }
    if (strycount > (uint8_t)0) {
        double try_count = (double)strycount-(double)1;
        calculate_retry(worker_ctx, session, identity->local_wot, try_count);
    }
    double rtt_value = (double)interval_ull;
    calculate_rtt(worker_ctx, session, identity->local_wot, rtt_value);
#if !defined(LONGINTV_TEST)
    printf("%sRTT Hello-3 Ack = %lf ms, Remote Ctr %u, Local Ctr %u\n", worker_ctx->label, session->rtt->value_prediction / 1e6, (unsigned int)session->security->remote_ctr, (unsigned int)session->security->local_ctr);
#endif
    //======================================================================
    session->hello4_ack.ack_sent = true;
    session->heartbeat.heartbeat_cnt = 0x00;
    session->heartbeat.heartbeat.ack_rcvd = true;
    session->heartbeat.heartbeat.ack_rcvd_time = current_time.r_uint64_t;
    //======================================================================
    return SUCCESS;
}
