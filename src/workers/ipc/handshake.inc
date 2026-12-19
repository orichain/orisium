status_t handle_workers_ipc_hello1_ack(worker_context_t *worker_ctx, ipc_raw_protocol_t_status_t *ircvdi) {
    if (!worker_ctx->hello1_sent) {
        LOG_ERROR("%sBelum pernah mengirim HELLO1", worker_ctx->label);
        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return FAILURE;
    }
    if (worker_ctx->hello1_ack_rcvd) {
        LOG_ERROR("%sSudah ada HELLO1_ACK", worker_ctx->label);
        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return FAILURE;
    }
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(worker_ctx->label, &worker_ctx->oritlsf_pool,
                                                                  worker_ctx->aes_key, worker_ctx->remote_nonce, &worker_ctx->remote_ctr,
                                                                  (uint8_t*)ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
                                                                  );
    if (deserialized_ircvdi.status != SUCCESS) {
        LOG_ERROR("%sipc_deserialize gagal dengan status %d.", worker_ctx->label, deserialized_ircvdi.status);
        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return FAILURE;
    } else {
        LOG_DEBUG("%sipc_deserialize BERHASIL.", worker_ctx->label);
        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    }
    ipc_protocol_t* received_protocol = deserialized_ircvdi.r_ipc_protocol_t;
    ipc_master_worker_hello1_ack_t *ihello1_acki = received_protocol->payload.ipc_master_worker_hello1_ack;
    memcpy(worker_ctx->kem_ciphertext, ihello1_acki->kem_ciphertext, KEM_CIPHERTEXT_BYTES);
    if (KEM_DECODE_SHAREDSECRET(worker_ctx->kem_sharedsecret, worker_ctx->kem_ciphertext, worker_ctx->kem_privatekey) != 0) {
        LOG_ERROR("%sFailed to KEM_DECODE_SHAREDSECRET. Worker error. Initiating graceful shutdown...", worker_ctx->label);
        worker_ctx->shutdown_requested = 1;
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    //----------------------------------------------------------------------
    // Temporary Key
    //----------------------------------------------------------------------
    uint8_t aes_key[HASHES_BYTES];
    kdf(aes_key, HASHES_BYTES, worker_ctx->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"aes_key", 7);
    uint8_t local_nonce[AES_NONCE_BYTES];
    if (generate_nonce(worker_ctx->label, local_nonce) != SUCCESS) {
        LOG_ERROR("%sFailed to generate_nonce. Worker error. Initiating graceful shutdown...", worker_ctx->label);
        worker_ctx->shutdown_requested = 1;
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    uint32_t local_ctr = (uint32_t)0;
    //----------------------------------------------------------------------
    // HELLO2 Memakai mac_key baru
    //----------------------------------------------------------------------
    kdf(worker_ctx->mac_key, HASHES_BYTES, worker_ctx->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"mac_key", 7);
    //----------------------------------------------------------------------
    uint8_t wot_index[sizeof(uint8_t) + sizeof(uint8_t)];
    uint8_t encrypted_wot_index[sizeof(uint8_t) + sizeof(uint8_t)];
    uint8_t encrypted_wot_index1[AES_NONCE_BYTES + sizeof(uint8_t) + sizeof(uint8_t)];
    uint8_t encrypted_wot_index2[AES_NONCE_BYTES + sizeof(uint8_t) + sizeof(uint8_t) + AES_TAG_BYTES];
    memcpy(encrypted_wot_index1, local_nonce, AES_NONCE_BYTES);
    memcpy(wot_index, (uint8_t *)worker_ctx->wot, sizeof(uint8_t));
    memcpy(wot_index + sizeof(uint8_t), worker_ctx->index, sizeof(uint8_t));
    //======================================================================
    const size_t data_len = sizeof(uint8_t) + sizeof(uint8_t);
    if (encrypt_decrypt_256(
        worker_ctx->label,
        &worker_ctx->oritlsf_pool,
        aes_key,
        local_nonce,
        &local_ctr,
        wot_index,
        encrypted_wot_index,
        data_len
    ) != SUCCESS
    )
    {
        worker_ctx->shutdown_requested = 1;
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    //======================================================================
    memcpy(encrypted_wot_index1 + AES_NONCE_BYTES, encrypted_wot_index, sizeof(uint8_t) + sizeof(uint8_t));
    //======================================================================
    uint8_t mac[AES_TAG_BYTES];
    const size_t data_4mac_len = AES_NONCE_BYTES + sizeof(uint8_t) + sizeof(uint8_t);
    calculate_mac(worker_ctx->mac_key, encrypted_wot_index1, mac, data_4mac_len);
    //======================================================================
    memcpy(encrypted_wot_index2, encrypted_wot_index1, AES_NONCE_BYTES + sizeof(uint8_t) + sizeof(uint8_t));
    memcpy(encrypted_wot_index2 + AES_NONCE_BYTES + sizeof(uint8_t) + sizeof(uint8_t), mac, AES_TAG_BYTES);
    //======================================================================
    if (worker_master_hello2(worker_ctx, encrypted_wot_index2) != SUCCESS) {
        LOG_ERROR("%sFailed to worker_master_hello2. Worker error. Initiating graceful shutdown...", worker_ctx->label);
        worker_ctx->shutdown_requested = 1;
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    memset(aes_key, 0, HASHES_BYTES);
    memcpy(worker_ctx->local_nonce, local_nonce, AES_NONCE_BYTES);
    memset(local_nonce, 0, AES_NONCE_BYTES);
    worker_ctx->local_ctr = local_ctr;
    memcpy(worker_ctx->remote_nonce, ihello1_acki->nonce, AES_NONCE_BYTES);
    worker_ctx->hello1_ack_rcvd = true;
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}

status_t handle_workers_ipc_hello2_ack(worker_context_t *worker_ctx, double initial_delay_ms, ipc_raw_protocol_t_status_t *ircvdi) {
    if (!worker_ctx->hello2_sent) {
        LOG_ERROR("%sBelum pernah mengirim HELLO2", worker_ctx->label);
        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return FAILURE;
    }
    if (worker_ctx->hello2_ack_rcvd) {
        LOG_ERROR("%sSudah ada HELLO2_ACK", worker_ctx->label);
        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return FAILURE;
    }
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(worker_ctx->label, &worker_ctx->oritlsf_pool,
                                                                  worker_ctx->aes_key, worker_ctx->remote_nonce, &worker_ctx->remote_ctr,
                                                                  (uint8_t*)ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
                                                                  );
    if (deserialized_ircvdi.status != SUCCESS) {
        LOG_ERROR("%sipc_deserialize gagal dengan status %d.", worker_ctx->label, deserialized_ircvdi.status);
        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return FAILURE;
    } else {
        LOG_DEBUG("%sipc_deserialize BERHASIL.", worker_ctx->label);
        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    }
    ipc_protocol_t* received_protocol = deserialized_ircvdi.r_ipc_protocol_t;
    ipc_master_worker_hello2_ack_t *ihello2_acki = received_protocol->payload.ipc_master_worker_hello2_ack;
    //======================================================================
    // Ambil remote_nonce
    // Set remote_ctr = 0
    // Ambil encrypter wot+index
    // Ambil Mac
    // Cocokkan MAc
    // Decrypt wot dan index
    //======================================================================
    uint32_t remote_ctr = (uint32_t)0;
    uint8_t encrypted_wot_index[sizeof(uint8_t) + sizeof(uint8_t)];
    memcpy(encrypted_wot_index, ihello2_acki->encrypted_wot_index, sizeof(uint8_t) + sizeof(uint8_t));
    uint8_t data_mac[AES_TAG_BYTES];
    memcpy(data_mac, ihello2_acki->encrypted_wot_index + sizeof(uint8_t) + sizeof(uint8_t), AES_TAG_BYTES);
    //----------------------------------------------------------------------
    // Tmp aes_key
    //----------------------------------------------------------------------
    uint8_t aes_key[HASHES_BYTES];
    kdf(aes_key, HASHES_BYTES, worker_ctx->kem_sharedsecret, KEM_SHAREDSECRET_BYTES, (uint8_t *)"aes_key", 7);
    //----------------------------------------------------------------------
    // cek Mac
    //----------------------------------------------------------------------
    const size_t data_len_0 = sizeof(uint8_t) + sizeof(uint8_t);
    if (compare_mac(
        worker_ctx->mac_key,
        encrypted_wot_index,
        data_len_0,
        data_mac
    ) != SUCCESS
    )
    {
        LOG_ERROR("%sIPC Hello2 Ack Mac mismatch!", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE_MACMSMTCH;
    }
    //----------------------------------------------------------------------
    // Decrypt
    //----------------------------------------------------------------------
    uint8_t decrypted_wot_index[sizeof(uint8_t) + sizeof(uint8_t)];
    const size_t data_len = sizeof(uint8_t) + sizeof(uint8_t);
    if (encrypt_decrypt_256(
        worker_ctx->label,
        &worker_ctx->oritlsf_pool,
        aes_key,
        worker_ctx->remote_nonce,
        &remote_ctr,
        encrypted_wot_index,
        decrypted_wot_index,
        data_len
    ) != SUCCESS
    )
    {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    //======================================================================
    //----------------------------------------------------------------------
    // Mencocokkan wot index
    //----------------------------------------------------------------------
    worker_type_t data_wot;
    memcpy((uint8_t *)&data_wot, decrypted_wot_index, sizeof(uint8_t));
    if (*(uint8_t *)worker_ctx->wot != *(uint8_t *)&data_wot) {
        LOG_ERROR("%sberbeda wot. Worker error...", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    uint8_t data_index;
    memcpy(&data_index, decrypted_wot_index + sizeof(uint8_t), sizeof(uint8_t));
    if (*worker_ctx->index != data_index) {
        LOG_ERROR("%sberbeda index. Worker error...", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    //----------------------------------------------------------------------
    if (!worker_ctx->is_rekeying) {
        //----------------------------------------------------------------------
        // Aktifkan Heartbeat Karna security/Enkripsi Sudah Ready
        //----------------------------------------------------------------------
        uint64_t delay_us = (uint64_t)(worker_hb_interval_us() + initial_delay_ms * 1e3);
        if (async_timer_arm_us(worker_ctx->label, &worker_ctx->async, &worker_ctx->heartbeat_timer, delay_us) != SUCCESS) {
            worker_ctx->shutdown_requested = 1;
            CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
            return FAILURE;
        }
    }
    //----------------------------------------------------------------------
    // Menganggap data valid dengan integritas
    //----------------------------------------------------------------------
    memcpy(worker_ctx->aes_key, aes_key, HASHES_BYTES);
    memset(aes_key, 0, HASHES_BYTES);
    worker_ctx->remote_ctr = remote_ctr;
    worker_ctx->hello2_ack_rcvd = true;
    //----------------------------------------------------------------------
    if (worker_ctx->is_rekeying) {
        worker_ctx->is_rekeying = false;
        ipc_protocol_queue_t *current_pqueue;
        while ((current_pqueue = ipc_pop_head_protocol_queue(
                &worker_ctx->rekeying_queue_head, &worker_ctx->rekeying_queue_tail)) != NULL) {
            ssize_t_status_t send_result = send_ipc_protocol_message(
                worker_ctx->label,
                &worker_ctx->oritlsf_pool,
                worker_ctx->aes_key,
                worker_ctx->mac_key,
                worker_ctx->local_nonce,
                &worker_ctx->local_ctr,
                current_pqueue->uds_fd,
                current_pqueue->buffer,
                current_pqueue->p
            );
            if (send_result.status != SUCCESS) {
                LOG_ERROR("%sFailed to sent rekeying queue data to Master.", worker_ctx->label);
            } else {
                LOG_DEBUG("%sSent rekeying queue data to Master.", worker_ctx->label);
            }
            ipc_free_protocol_queue_node(&worker_ctx->oritlsf_pool, &current_pqueue);
        }
    }
    //----------------------------------------------------------------------
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}
