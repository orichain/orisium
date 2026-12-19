status_t retry_control_packet_ack(
    worker_context_t *worker_ctx,
    orilink_identity_t *identity,
    orilink_security_t *security,
    packet_ack_t *control_packet_ack,
    orilink_protocol_type_t orilink_protocol
)
{
    //======================================================================
    // Initalize Or FAILURE Now
    //----------------------------------------------------------------------
    uint64_t_status_t current_time = get_monotonic_time_ns(worker_ctx->label);
    if (current_time.status != SUCCESS) {
        if (control_packet_ack->udp_data) oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&control_packet_ack->udp_data->data);
        oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&control_packet_ack->udp_data);
        return FAILURE;
    }
    control_packet_ack->ack_sent_try_count++;
    control_packet_ack->ack_sent_time = current_time.r_uint64_t;
    //----------------------------------------------------------------------
    // Update trycount
    //----------------------------------------------------------------------
    const size_t trycount_offset = AES_TAG_BYTES +
        sizeof(uint32_t) +
        ORILINK_VERSION_BYTES +

        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +

        sizeof(uint64_t) +

        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t);
    memcpy(control_packet_ack->udp_data->data + trycount_offset, &control_packet_ack->ack_sent_try_count, sizeof(uint8_t));
    uint8_t key0[HASHES_BYTES];
    memset(key0, 0, HASHES_BYTES);
    if (memcmp(
        security->mac_key,
        key0,
        HASHES_BYTES
    ) != 0
    )
    {
        const size_t data_4mac_offset = AES_TAG_BYTES;
        size_t data_4mac_len = control_packet_ack->udp_data->len - AES_TAG_BYTES;
        uint8_t *data_4mac = control_packet_ack->udp_data->data + data_4mac_offset;
        uint8_t mac[AES_TAG_BYTES];
        calculate_mac(security->mac_key, data_4mac, mac, data_4mac_len);
        memcpy(control_packet_ack->udp_data->data, mac, AES_TAG_BYTES);
    } else {
        uint8_t rendom_mac[AES_TAG_BYTES];
        generate_fast_salt(rendom_mac, AES_TAG_BYTES);
        memcpy(control_packet_ack->udp_data->data, rendom_mac, AES_TAG_BYTES);
    }
    //----------------------------------------------------------------------
    if (worker_master_udp_data_ack_send_ipc(
        worker_ctx->label,
        worker_ctx,
        identity->local_wot,
        identity->local_index,
        identity->local_session_index,
        (uint8_t)orilink_protocol,
        control_packet_ack->ack_sent_try_count,
        &identity->remote_addr,
        control_packet_ack
    ) != SUCCESS
    )
    {
        if (control_packet_ack->udp_data) oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&control_packet_ack->udp_data->data);
        oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&control_packet_ack->udp_data);
        return FAILURE;
    }
    //======================================================================
    return SUCCESS;
}

status_t retry_control_packet(
    worker_context_t *worker_ctx,
    orilink_identity_t *identity,
    orilink_security_t *security,
    packet_t *control_packet,
    orilink_protocol_type_t orilink_protocol
)
{
    //======================================================================
    // Initalize Or FAILURE Now
    //----------------------------------------------------------------------
    uint64_t_status_t current_time = get_monotonic_time_ns(worker_ctx->label);
    if (current_time.status != SUCCESS) {
        if (control_packet->udp_data) oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&control_packet->udp_data->data);
        oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&control_packet->udp_data);
        return FAILURE;
    }
    control_packet->sent_try_count++;
    control_packet->sent_time = current_time.r_uint64_t;
    //----------------------------------------------------------------------
    // Update trycount
    //----------------------------------------------------------------------
    const size_t trycount_offset = AES_TAG_BYTES +
        sizeof(uint32_t) +
        ORILINK_VERSION_BYTES +

        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +

        sizeof(uint64_t) +

        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t) +
        sizeof(uint8_t);
    memcpy(control_packet->udp_data->data + trycount_offset, &control_packet->sent_try_count, sizeof(uint8_t));
    uint8_t key0[HASHES_BYTES];
    memset(key0, 0, HASHES_BYTES);
    if (memcmp(
        security->mac_key,
        key0,
        HASHES_BYTES
    ) != 0
    )
    {
        const size_t data_4mac_offset = AES_TAG_BYTES;
        size_t data_4mac_len = control_packet->udp_data->len - AES_TAG_BYTES;
        uint8_t *data_4mac = control_packet->udp_data->data + data_4mac_offset;
        uint8_t mac[AES_TAG_BYTES];
        calculate_mac(security->mac_key, data_4mac, mac, data_4mac_len);
        memcpy(control_packet->udp_data->data, mac, AES_TAG_BYTES);
    } else {
        uint8_t rendom_mac[AES_TAG_BYTES];
        generate_fast_salt(rendom_mac, AES_TAG_BYTES);
        memcpy(control_packet->udp_data->data, rendom_mac, AES_TAG_BYTES);
    }
    //----------------------------------------------------------------------
    if (worker_master_udp_data_send_ipc(
        worker_ctx->label,
        worker_ctx,
        identity->local_wot,
        identity->local_index,
        identity->local_session_index,
        (uint8_t)orilink_protocol,
        control_packet->sent_try_count,
        &identity->remote_addr,
        control_packet
    ) != SUCCESS
    )
    {
        if (control_packet->udp_data) oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&control_packet->udp_data->data);
        oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&control_packet->udp_data);
        return FAILURE;
    }
    //======================================================================
    return SUCCESS;
}
