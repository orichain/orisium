status_t cow_disconnect_start(worker_context_t *worker_ctx, cow_c_session_t *session);

status_t handle_workers_ipc_cow_connect(worker_context_t *worker_ctx, void **worker_sessions, ipc_raw_protocol_t_status_t *ircvdi) {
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
    uint8_t slot_found;
    uint64_t id_connection;
    const struct sockaddr_in6 *remote_addr;
    if (received_protocol->type != IPC_LOGIC_COW_SESSION) {
        LOG_ERROR("%sInvalid COW connect protocol %u.", worker_ctx->label, (unsigned)received_protocol->type);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE_IPYLD;
    }
    const ipc_logic_cow_connect_t *request = received_protocol->payload.ipc_logic_cow_connect;
    if (request->src_wot != LOGIC || request->src_index >= MAX_LOGIC_WORKERS ||
        request->dst_wot != COW || request->dst_index != *worker_ctx->index ||
        request->dst_session_index != request->session_index ||
        (request->connection_type != CCN_AB_TIMESYNC && request->connection_type != CDCN_AB_TIMESYNC)) {
        LOG_ERROR("%sInvalid LOGIC COW CONNECT assignment.", worker_ctx->label);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE_IPYLD;
    }
    slot_found = request->session_index;
    id_connection = request->id_connection;
    remote_addr = &request->remote_addr;
    //----------------------------------------------------------------------
    if (*worker_ctx->wot != COW || !worker_sessions || slot_found >= MAX_CONNECTION_PER_COW_WORKER) {
        LOG_ERROR("%sInvalid COW connection slot %u.", worker_ctx->label, (unsigned)slot_found);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE_IPYLD;
    }
    cow_c_session_t *session = ((cow_c_session_t **)worker_sessions)[slot_found];
    if (!session || !session->identity || !session->security) {
        LOG_ERROR("%sCOW connection slot %u is not initialized.", worker_ctx->label, (unsigned)slot_found);
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    orilink_identity_t *identity = session->identity;
    orilink_security_t *security = session->security;
    session->connection_type = request->connection_type;
    identity->remote_addr = *remote_addr;
    if (request->connection_type == CDCN_AB_TIMESYNC) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return cow_disconnect_start(worker_ctx, session);
    }
    //======================================================================
    // Initalize Or FAILURE Now
    //----------------------------------------------------------------------
    uint64_t_status_t current_time = get_monotonic_time_ns(worker_ctx->label);
    if (current_time.status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    session->hello1.sent_try_count++;
    session->hello1.sent_time = current_time.r_uint64_t;
    //======================================================================
    identity->id_connection = id_connection;
    orilink_protocol_t_status_t orilink_cmd_result = orilink_prepare_cmd_hello1(
        worker_ctx->label,
        &worker_ctx->oritlsf_pool,
        0x01,
        //----------------------------------------------------------------------
        // Hello1 remote and local wot, index and session index is the same
        // Hello1 Don't know remote wot, index and session index
        //----------------------------------------------------------------------
        identity->local_wot,
        identity->local_index,
        identity->local_session_index,
        //----------------------------------------------------------------------
        identity->local_wot,
        identity->local_index,
        identity->local_session_index,
        identity->id_connection,
        identity->local_id,
        security->kem_publickey,
        session->hello1.sent_try_count
    );
    if (orilink_cmd_result.status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    session->hello1.udp_data = create_orilink_raw_protocol_packet(
        worker_ctx->label,
        &worker_ctx->oritlsf_pool,
        security->aes_key,
        security->mac_key,
        security->local_nonce,
        &security->local_ctr,
        orilink_cmd_result.r_orilink_protocol_t
    );
    CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &orilink_cmd_result.r_orilink_protocol_t);
    if (!session->hello1.udp_data || session->hello1.udp_data->status != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    //print_hex("COW Sending Hello1 ", udp_data->data, udp_data->len, 1);
    if (worker_master_udp_data_send_ipc(
        worker_ctx->label,
        worker_ctx,
        identity->local_wot,
        identity->local_index,
        identity->local_session_index,
        (uint8_t)ORILINK_HELLO1,
        session->hello1.sent_try_count,
        &identity->remote_addr,
        &session->hello1
    ) != SUCCESS
    )
    {
        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    //======================================================================
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    //======================================================================
    session->hello1.sent = true;
    //======================================================================
    return SUCCESS;
}
