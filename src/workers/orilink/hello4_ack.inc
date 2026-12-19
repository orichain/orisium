status_t handle_workers_ipc_udp_data_sio_hello4_ack(worker_context_t *worker_ctx, ipc_protocol_t* received_protocol, cow_c_session_t *session, orilink_identity_t *identity, orilink_security_t *security, struct sockaddr_in6 *remote_addr, orilink_raw_protocol_t *oudp_datao) {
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
    //print_hex("COW Receiving Hello4 Ack ", (uint8_t*)oudp_datao->recv_buffer, oudp_datao->n, 1);
    if (!session->hello4.sent) {
        LOG_ERROR("%sReceive Hello4_Ack But This Worker Session Is Never Sending Hello4.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        return FAILURE;
    }
    //----------------------------------------------------------------------
    if (session->hello4.ack_rcvd) {
        LOG_DEBUG("%sHello4_Ack Received Already. Ignoring duplicate.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &oudp_datao);
        return SUCCESS;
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
    orilink_hello4_ack_t *ohello4_ack = received_orilink_protocol->payload.orilink_hello4_ack;
    //======================================================================
    // Ambil remote_nonce
    // Set remote_ctr = 0
    // Ambil encrypter wot+index
    // Ambil Mac
    // Cocokkan MAc
    // Decrypt wot dan index
    //======================================================================
    uint32_t remote_ctr = (uint32_t)0;
    uint8_t encrypted_local_identity[sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t)];
    memcpy(encrypted_local_identity, ohello4_ack->encrypted_remote_identity, sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t));
    uint8_t data_mac0[AES_TAG_BYTES];
    memcpy(data_mac0, ohello4_ack->encrypted_remote_identity + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t), AES_TAG_BYTES);
    //----------------------------------------------------------------------
    // Tmp aes_key
    //----------------------------------------------------------------------
    uint8_t aes_key[HASHES_BYTES];
    kdf(aes_key, HASHES_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"aes_key", 7);
    //----------------------------------------------------------------------
    // cek Mac
    //----------------------------------------------------------------------
    const size_t data_len_0 = sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t);
    if (compare_mac(
        security->mac_key,
        encrypted_local_identity,
        data_len_0,
        data_mac0
    ) != SUCCESS
    )
    {
        LOG_ERROR("%sORILINK Hello4 Ack Mac mismatch!", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //----------------------------------------------------------------------
    // Decrypt
    //----------------------------------------------------------------------
    uint8_t decrypted_local_identity[sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t)];
    const size_t data_len = sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t);
    if (encrypt_decrypt_256(
        worker_ctx->label,
        &worker_ctx->oritlsf_pool,
        aes_key,
        security->remote_nonce,
        &remote_ctr,
        encrypted_local_identity,
        decrypted_local_identity,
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
    worker_type_t data_wot0;
    memcpy((uint8_t *)&data_wot0, decrypted_local_identity, sizeof(uint8_t));
    if (*(uint8_t *)&identity->local_wot != *(uint8_t *)&data_wot0) {
        LOG_ERROR("%sberbeda wot %d <=> %d. Worker error...", worker_ctx->label, data_wot0, identity->local_wot);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    uint8_t data_index0;
    memcpy(&data_index0, decrypted_local_identity + sizeof(uint8_t), sizeof(uint8_t));
    if (identity->local_index != data_index0) {
        LOG_ERROR("%sberbeda index. Worker error...", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    uint8_t data_session_index0;
    memcpy(&data_session_index0, decrypted_local_identity + sizeof(uint8_t) + sizeof(uint8_t), sizeof(uint8_t));
    if (identity->local_session_index != data_session_index0) {
        LOG_ERROR("%sberbeda session_index.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    uint64_t local_id_be;
    memcpy(&local_id_be, decrypted_local_identity + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t), sizeof(uint64_t));
    uint64_t local_id = be64toh(local_id_be);
    if (local_id != identity->local_id) {
        LOG_ERROR("%sberbeda id.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //======================================================================
    uint8_t encrypted_remote_identity[sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t)];
    memcpy(encrypted_remote_identity, ohello4_ack->encrypted_local_identity, sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t));
    uint8_t data_mac1[AES_TAG_BYTES];
    memcpy(data_mac1, ohello4_ack->encrypted_local_identity + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t), AES_TAG_BYTES);
    //----------------------------------------------------------------------
    // cek Mac
    //----------------------------------------------------------------------
    if (compare_mac(
        security->mac_key,
        encrypted_remote_identity,
        data_len_0,
        data_mac1
    ) != SUCCESS
    )
    {
        LOG_ERROR("%sORILINK Hello4 Ack Mac mismatch!", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //----------------------------------------------------------------------
    // Decrypt
    //----------------------------------------------------------------------
    uint8_t decrypted_remote_identity[sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint64_t)];
    if (encrypt_decrypt_256(
        worker_ctx->label,
        &worker_ctx->oritlsf_pool,
        aes_key,
        security->remote_nonce,
        &remote_ctr,
        encrypted_remote_identity,
        decrypted_remote_identity,
        data_len
    ) != SUCCESS
    )
    {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    //----------------------------------------------------------------------
    // Mencocokkan wot index
    //----------------------------------------------------------------------
    worker_type_t data_wot1;
    memcpy((uint8_t *)&data_wot1, decrypted_remote_identity, sizeof(uint8_t));
    if (*(uint8_t *)&identity->remote_wot != *(uint8_t *)&data_wot1) {
        LOG_ERROR("%sberbeda wot %d <=> %d. Worker error...", worker_ctx->label, data_wot1, identity->local_wot);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    uint8_t data_index1;
    memcpy(&data_index1, decrypted_remote_identity + sizeof(uint8_t), sizeof(uint8_t));
    if (identity->remote_index != data_index1) {
        LOG_ERROR("%sberbeda index. Worker error...", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    uint8_t data_session_index1;
    memcpy(&data_session_index1, decrypted_remote_identity + sizeof(uint8_t) + sizeof(uint8_t), sizeof(uint8_t));
    if (identity->remote_session_index != data_session_index1) {
        LOG_ERROR("%sberbeda session_index.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    uint64_t remote_id_be;
    memcpy(&remote_id_be, decrypted_remote_identity + sizeof(uint8_t) + sizeof(uint8_t) + sizeof(uint8_t), sizeof(uint64_t));
    uint64_t remote_id = be64toh(remote_id_be);
    //----------------------------------------------------------------------
    // Verifikasi identitas AB untuk koneksi CCN_AB_TIMESYNC
    //----------------------------------------------------------------------
    if (session->connection_type == CCN_AB_TIMESYNC) {
        const uint8_t (*ab_signing_public_key)[SIGN_PUBLICKEY_BYTES] = NULL;
        for (size_t i = 0; i < GENESIS_AB_COUNT; i++) {
            if (memcmp(&remote_addr->sin6_addr, *genesis_ab_entries[i].ip_address, IPV6_ADDRESS_LEN) == 0) {
                ab_signing_public_key = genesis_ab_entries[i].signing_public_key;
                break;
            }
        }
        if (!ab_signing_public_key) {
            LOG_ERROR("%sAB address is not registered in genesis.", worker_ctx->label);
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
            return FAILURE;
        }
        uint8_t ab_auth_message[ORILINK_AB_AUTH_MESSAGE_SIZE];
        size_t ab_auth_len = orilink_ab_auth_message(ab_auth_message, security->kem_sharedsecret, identity->id_connection);
        status_t ab_auth = SIGN_VERIFY_SIGNATURE(ohello4_ack->ab_signature, sizeof(ohello4_ack->ab_signature),
                ab_auth_message, ab_auth_len, *ab_signing_public_key) == 0 ? SUCCESS : FAILURE;
        memset(ab_auth_message, 0, sizeof(ab_auth_message));
        if (ab_auth != SUCCESS) {
            LOG_ERROR("%sAB signature verification failed.", worker_ctx->label);
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
            return FAILURE;
        }
        LOG_INFO("%sAB identity verified.", worker_ctx->label);
    }
    //----------------------------------------------------------------------
    uint64_t_status_t current_time = get_monotonic_time_ns(worker_ctx->label);
    if (current_time.status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    session->heartbeat.heartbeat.sent_try_count++;
    session->heartbeat.heartbeat.sent_time = current_time.r_uint64_t;
    //======================================================================
    double hb_interval = node_hb_interval_with_jitter_us(session->rtt->value_prediction, session->retry->value_prediction);
    session->heartbeat.last_send_heartbeat_interval = hb_interval;
#if !defined(LONGINTV_TEST)
    printf("%sSend HB Interval %f us\n", worker_ctx->label, hb_interval);
#endif
    //======================================================================
    l_inc_ctr = 0x01;
    orilink_protocol_t_status_t orilink_cmd_result = orilink_prepare_cmd_heartbeat(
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
        remote_id,
        hb_interval,
        session->heartbeat.heartbeat.sent_try_count
    );
    if (orilink_cmd_result.status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        return FAILURE;
    }
    session->heartbeat.heartbeat.udp_data = create_orilink_raw_protocol_packet(
        worker_ctx->label,
        &worker_ctx->oritlsf_pool,
        aes_key,
        security->mac_key,
        security->local_nonce,
        &security->local_ctr,
        orilink_cmd_result.r_orilink_protocol_t
    );
    CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &orilink_cmd_result.r_orilink_protocol_t);
    if (session->heartbeat.heartbeat.udp_data->status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        if (l_inc_ctr != 0xFF) {
            decrement_ctr(&security->local_ctr, security->local_nonce);
        }
        return FAILURE;
    }
    if (worker_master_udp_data_send_ipc(
        worker_ctx->label,
        worker_ctx,
        identity->local_wot,
        identity->local_index,
        identity->local_session_index,
        (uint8_t)ORILINK_HEARTBEAT,
        session->heartbeat.heartbeat.sent_try_count,
        remote_addr,
        &session->heartbeat.heartbeat
    ) != SUCCESS
    )
    {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
        if (l_inc_ctr != 0xFF) {
            decrement_ctr(&security->local_ctr, security->local_nonce);
        }
        return FAILURE;
    }
    //======================================================================
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    //----------------------------------------------------------------------
    memcpy(&identity->remote_addr, remote_addr, sizeof(struct sockaddr_in6));
    memcpy(security->aes_key, aes_key, HASHES_BYTES);
    memset(aes_key, 0, HASHES_BYTES);
    identity->remote_id = remote_id;
    security->remote_ctr = remote_ctr;
    kdf(security->local_info_nonce, AES_NONCE_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"local_nonce_info", sizeof("local_nonce_info") - 1);
    kdf(security->remote_info_nonce, AES_NONCE_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"remote_nonce_info", sizeof("remote_nonce_info") - 1);
    security->local_info_ctr = security->local_ctr;
    security->remote_info_ctr = security->remote_ctr;
    kdf(security->local_data_req_nonce, AES_NONCE_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"local_nonce_data_req", sizeof("local_nonce_data_req") - 1);
    kdf(security->remote_data_req_nonce, AES_NONCE_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"remote_nonce_data_req", sizeof("remote_nonce_data_req") - 1);
    security->local_data_req_ctr = security->local_ctr;
    security->remote_data_req_ctr = security->remote_ctr;
    kdf(security->local_disconnect_nonce, AES_NONCE_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"local_nonce_disconnect", sizeof("local_nonce_disconnect") - 1);
    kdf(security->remote_disconnect_nonce, AES_NONCE_BYTES, security->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"remote_nonce_disconnect", sizeof("remote_nonce_disconnect") - 1);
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
    CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &received_orilink_protocol);
    //======================================================================
    //
    //----------------------------------------------------------------------
    if (session->hello4.sent_try_count > (uint8_t)0) {
        double try_count = (double)session->hello4.sent_try_count-(double)1;
        calculate_retry(worker_ctx, session, identity->local_wot, try_count);
    }
    //======================================================================
    session->hello4.ack_rcvd_time = current_time.r_uint64_t;
    uint64_t interval_ull = session->hello4.ack_rcvd_time - session->hello4.sent_time;
    double rtt_value = (double)interval_ull;
    calculate_rtt(worker_ctx, session, identity->local_wot, rtt_value);
#if !defined(LONGINTV_TEST)
    printf("%sRTT Hello-4 = %lf ms, Remote Ctr %u, Local Ctr %u\n", worker_ctx->label, session->rtt->value_prediction / 1e6, (unsigned int)session->security->remote_ctr, (unsigned int)session->security->local_ctr);
#endif
    //======================================================================
    session->hello4.ack_rcvd = true;
    //======================================================================
    // Heartbeat Ack Security 1 & Security 2 Open
    //======================================================================
    session->heartbeat.heartbeat.sent = true;
    session->heartbeat.heartbeat.ack_rcvd = false;
    cleanup_control_packet(worker_ctx, &session->hello4, false, true);
    //======================================================================
    // Heartbeat Security 1 & Security 2 Open
    //======================================================================
    session->heartbeat.heartbeat_ack.ack_sent = true;
    session->heartbeat.heartbeat_ack.rcvd = false;
    //======================================================================
    if (worker_master_info(worker_ctx, identity->local_session_index, IT_SECURE) != SUCCESS) {
        LOG_ERROR("%sFailed to send IT_SECURE to Master.", worker_ctx->label);
    }
    //======================================================================
    return SUCCESS;
}
