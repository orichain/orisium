status_t setup_master(const char *label, master_context_t *master_ctx) {
    async_timer_init(&master_ctx->check_healthy_timer);
    database_init_env(label, &g_nodekeys_env, NODEKEYS_PATH, NODEKEYS_MAPSIZE, NODEKEYS_TABLES);
    database_open(label, g_nodekeys_env, &g_nodekeys_keys, NODEKEYS_KEYS_NAME, 0);
    database_init_env(label, &g_dataab_env, DATAAB_PATH, DATAAB_MAPSIZE, DATAAB_TABLES);
    database_open(label, g_dataab_env, &g_dataab_metrics, DATAAB_METRICS_NAME, 0);
    database_init_env(label, &g_database_env, DATABASE_PATH, DATABASE_MAPSIZE, DATABASE_TABLES);
    database_open(label, g_database_env, &g_database_pkhash, DATABASE_PKHASH_NAME, 0);
    database_open(label, g_database_env, &g_database_era, DATABASE_ERA_NAME, 0);
    master_ctx->arena_buffer = (uint8_t *)calloc(1, MASTER_ARENA_SIZE);
    int result = oritlsf_setup_pool(&master_ctx->oritlsf_pool, master_ctx->arena_buffer, MASTER_ARENA_SIZE);
    if (result != 0) {
        LOG_ERROR("%sFailed To oritlsf_setup_pool", "[ORITLSF]: ");
        return FAILURE;
    }
    oritlsf_pool = &master_ctx->oritlsf_pool;
    master_ctx->shutdown_event_fd = (et_buffered_event_id_t *)oritlsf_calloc(__FILE__, __LINE__,
            &master_ctx->oritlsf_pool,
            1,
            sizeof(et_buffered_event_id_t)
            );
    master_ctx->shutdown_event_fd->event_id = -1;
#if defined(__NetBSD__) || defined(__OpenBSD__) || defined(__FreeBSD__)
    master_ctx->shutdown_event_fd->event_type = EIT_USER;
#else
    master_ctx->shutdown_event_fd->event_type = EIT_FD;
#endif
    master_ctx->shutdown_event_fd->buffer = (et_buffer_t *)oritlsf_calloc(__FILE__, __LINE__,
            &master_ctx->oritlsf_pool,
            1,
            sizeof(et_buffer_t)
            );
    master_ctx->shutdown_event_fd->buffer->read_step = 0;
    master_ctx->shutdown_event_fd->buffer->buffer_in = NULL;
    master_ctx->shutdown_event_fd->buffer->in_size_tb = 0;
    master_ctx->shutdown_event_fd->buffer->in_size_c = 0;
    master_ctx->shutdown_event_fd->buffer->buffer_out = NULL;
    master_ctx->shutdown_event_fd->buffer->out_size_tb = 0;
    master_ctx->shutdown_event_fd->buffer->out_size_c = 0;
    master_ctx->sio_session = (master_worker_session_t *)oritlsf_calloc(__FILE__, __LINE__,
            &master_ctx->oritlsf_pool,
            MAX_SIO_WORKERS,
            sizeof(master_worker_session_t)
            );
    master_ctx->logic_session = (master_worker_session_t *)oritlsf_calloc(__FILE__, __LINE__,
            &master_ctx->oritlsf_pool,
            MAX_LOGIC_WORKERS,
            sizeof(master_worker_session_t)
            );
    master_ctx->cow_session = (master_worker_session_t *)oritlsf_calloc(__FILE__, __LINE__,
            &master_ctx->oritlsf_pool,
            MAX_COW_WORKERS,
            sizeof(master_worker_session_t)
            );
    master_ctx->dbr_session = (master_worker_session_t *)oritlsf_calloc(__FILE__, __LINE__,
            &master_ctx->oritlsf_pool,
            MAX_DBR_WORKERS,
            sizeof(master_worker_session_t)
            );
    master_ctx->dbw_session = (master_worker_session_t *)oritlsf_calloc(__FILE__, __LINE__,
            &master_ctx->oritlsf_pool,
            MAX_DBW_WORKERS,
            sizeof(master_worker_session_t)
            );
    master_ctx->sio_c_session = (master_sio_c_session_t *)oritlsf_calloc(__FILE__, __LINE__,
            &master_ctx->oritlsf_pool,
            MAX_MASTER_SIO_SESSIONS,
            sizeof(master_sio_c_session_t)
            );
    master_ctx->cow_c_session = (master_cow_c_session_t *)oritlsf_calloc(__FILE__, __LINE__,
            &master_ctx->oritlsf_pool,
            MAX_MASTER_COW_SESSIONS,
            sizeof(master_cow_c_session_t)
            );
    for (uint8_t ixxxx=0;ixxxx<MAX_SIO_WORKERS;++ixxxx) {
        master_ctx->sio_session[ixxxx].rekeying = (worker_rekeying_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(worker_rekeying_t)
                );
        master_ctx->sio_session[ixxxx].healthy = (oricle_double_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(oricle_double_t)
                );
        master_ctx->sio_session[ixxxx].upp = (uds_pair_pid_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(uds_pair_pid_t)
                );
        master_ctx->sio_session[ixxxx].security = (worker_security_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(worker_security_t)
                );
        master_ctx->sio_session[ixxxx].metrics = (worker_metrics_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(worker_metrics_t)
                );
        master_ctx->sio_session[ixxxx].avgtt = (oricle_long_double_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(oricle_long_double_t)
                );
        master_ctx->sio_session[ixxxx].buffer = (et_buffer_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(et_buffer_t)
                );
        et_buffer_t *buffer = master_ctx->sio_session[ixxxx].buffer;
        buffer->read_step = 0;
        buffer->buffer_in = NULL;
        buffer->in_size_tb = 0;
        buffer->in_size_c = 0;
        buffer->buffer_out = NULL;
        buffer->out_size_tb = 0;
        buffer->out_size_c = 0;
    }
    for (uint8_t ixxxx=0;ixxxx<MAX_LOGIC_WORKERS;++ixxxx) {
        master_ctx->logic_session[ixxxx].rekeying = (worker_rekeying_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(worker_rekeying_t)
                );
        master_ctx->logic_session[ixxxx].healthy = (oricle_double_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(oricle_double_t)
                );
        master_ctx->logic_session[ixxxx].upp = (uds_pair_pid_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(uds_pair_pid_t)
                );
        master_ctx->logic_session[ixxxx].security = (worker_security_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(worker_security_t)
                );
        master_ctx->logic_session[ixxxx].metrics = (worker_metrics_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(worker_metrics_t)
                );
        master_ctx->logic_session[ixxxx].avgtt = (oricle_long_double_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(oricle_long_double_t)
                );
        master_ctx->logic_session[ixxxx].buffer = (et_buffer_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(et_buffer_t)
                );
        et_buffer_t *buffer = master_ctx->logic_session[ixxxx].buffer;
        buffer->read_step = 0;
        buffer->buffer_in = NULL;
        buffer->in_size_tb = 0;
        buffer->in_size_c = 0;
        buffer->buffer_out = NULL;
        buffer->out_size_tb = 0;
        buffer->out_size_c = 0;
    }
    for (uint8_t ixxxx=0;ixxxx<MAX_COW_WORKERS;++ixxxx) {
        master_ctx->cow_session[ixxxx].rekeying = (worker_rekeying_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(worker_rekeying_t)
                );
        master_ctx->cow_session[ixxxx].healthy = (oricle_double_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(oricle_double_t)
                );
        master_ctx->cow_session[ixxxx].upp = (uds_pair_pid_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(uds_pair_pid_t)
                );
        master_ctx->cow_session[ixxxx].security = (worker_security_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(worker_security_t)
                );
        master_ctx->cow_session[ixxxx].metrics = (worker_metrics_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(worker_metrics_t)
                );
        master_ctx->cow_session[ixxxx].avgtt = (oricle_long_double_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(oricle_long_double_t)
                );
        master_ctx->cow_session[ixxxx].buffer = (et_buffer_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(et_buffer_t)
                );
        et_buffer_t *buffer = master_ctx->cow_session[ixxxx].buffer;
        buffer->read_step = 0;
        buffer->buffer_in = NULL;
        buffer->in_size_tb = 0;
        buffer->in_size_c = 0;
        buffer->buffer_out = NULL;
        buffer->out_size_tb = 0;
        buffer->out_size_c = 0;
    }
    for (uint8_t ixxxx=0;ixxxx<MAX_DBR_WORKERS;++ixxxx) {
        master_ctx->dbr_session[ixxxx].rekeying = (worker_rekeying_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(worker_rekeying_t)
                );
        master_ctx->dbr_session[ixxxx].healthy = (oricle_double_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(oricle_double_t)
                );
        master_ctx->dbr_session[ixxxx].upp = (uds_pair_pid_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(uds_pair_pid_t)
                );
        master_ctx->dbr_session[ixxxx].security = (worker_security_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(worker_security_t)
                );
        master_ctx->dbr_session[ixxxx].metrics = (worker_metrics_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(worker_metrics_t)
                );
        master_ctx->dbr_session[ixxxx].avgtt = (oricle_long_double_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(oricle_long_double_t)
                );
        master_ctx->dbr_session[ixxxx].buffer = (et_buffer_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(et_buffer_t)
                );
        et_buffer_t *buffer = master_ctx->dbr_session[ixxxx].buffer;
        buffer->read_step = 0;
        buffer->buffer_in = NULL;
        buffer->in_size_tb = 0;
        buffer->in_size_c = 0;
        buffer->buffer_out = NULL;
        buffer->out_size_tb = 0;
        buffer->out_size_c = 0;
    }
    for (uint8_t ixxxx=0;ixxxx<MAX_DBW_WORKERS;++ixxxx) {
        master_ctx->dbw_session[ixxxx].rekeying = (worker_rekeying_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(worker_rekeying_t)
                );
        master_ctx->dbw_session[ixxxx].healthy = (oricle_double_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(oricle_double_t)
                );
        master_ctx->dbw_session[ixxxx].upp = (uds_pair_pid_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(uds_pair_pid_t)
                );
        master_ctx->dbw_session[ixxxx].security = (worker_security_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(worker_security_t)
                );
        master_ctx->dbw_session[ixxxx].metrics = (worker_metrics_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(worker_metrics_t)
                );
        master_ctx->dbw_session[ixxxx].avgtt = (oricle_long_double_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(oricle_long_double_t)
                );
        master_ctx->dbw_session[ixxxx].buffer = (et_buffer_t *)oritlsf_calloc(__FILE__, __LINE__,
                &master_ctx->oritlsf_pool,
                1,
                sizeof(et_buffer_t)
                );
        et_buffer_t *buffer = master_ctx->dbw_session[ixxxx].buffer;
        buffer->read_step = 0;
        buffer->buffer_in = NULL;
        buffer->in_size_tb = 0;
        buffer->in_size_c = 0;
        buffer->buffer_out = NULL;
        buffer->out_size_tb = 0;
        buffer->out_size_c = 0;
    }
    //----------------------------------------------------------------------
    for (uint8_t sio_worker_idx=0;sio_worker_idx<MAX_SIO_WORKERS; ++sio_worker_idx) {
        for(uint8_t i = 0; i < MAX_CONNECTION_PER_SIO_WORKER; ++i) {
            master_ctx->sio_c_session[(sio_worker_idx * MAX_CONNECTION_PER_SIO_WORKER) + i].in_use = false;
            master_ctx->sio_c_session[(sio_worker_idx * MAX_CONNECTION_PER_SIO_WORKER) + i].in_secure = false;
            master_ctx->sio_c_session[(sio_worker_idx * MAX_CONNECTION_PER_SIO_WORKER) + i].sio_index = 0xff;
            memset(&master_ctx->sio_c_session[(sio_worker_idx * MAX_CONNECTION_PER_SIO_WORKER) + i].remote_addr, 0, sizeof(struct sockaddr_in6));
            master_ctx->sio_c_session[(sio_worker_idx * MAX_CONNECTION_PER_SIO_WORKER) + i].id_connection = 0xffffffffffffffff;
        }
    }
    for (uint8_t cow_worker_idx=0;cow_worker_idx<MAX_COW_WORKERS; ++cow_worker_idx) {
        for(uint8_t i = 0; i < MAX_CONNECTION_PER_COW_WORKER; ++i) {
            master_ctx->cow_c_session[(cow_worker_idx * MAX_CONNECTION_PER_COW_WORKER) + i].in_use = false;
            master_ctx->cow_c_session[(cow_worker_idx * MAX_CONNECTION_PER_COW_WORKER) + i].in_secure = false;
            master_ctx->cow_c_session[(cow_worker_idx * MAX_CONNECTION_PER_COW_WORKER) + i].cow_index = 0xff;
            master_ctx->cow_c_session[(cow_worker_idx * MAX_CONNECTION_PER_COW_WORKER) + i].logic_index = 0xff;
            master_ctx->cow_c_session[(cow_worker_idx * MAX_CONNECTION_PER_COW_WORKER) + i].connection_type = CCN_UNKNOWN;
            memset(&master_ctx->cow_c_session[(cow_worker_idx * MAX_CONNECTION_PER_COW_WORKER) + i].remote_addr, 0, sizeof(struct sockaddr_in6));
            master_ctx->cow_c_session[(cow_worker_idx * MAX_CONNECTION_PER_COW_WORKER) + i].id_connection = 0xffffffffffffffff;
        }
    }
    master_ctx->shutdown_requested = 0;
    master_ctx->hb_check_times = (uint16_t)0;
    master_ctx->jabatan = NOBODY;
    master_ctx->first_start = 1;
    master_ctx->next_timesync_deadline = 0;
    master_ctx->orilink_ab_queue_head = NULL;
    master_ctx->disconnect_ack_head = NULL;
    master_ctx->orilink_ab_queue_tail = NULL;
    master_ctx->is_rekeying = false;
    master_ctx->all_workers_is_ready = false;
    master_ctx->last_sio_rr_idx = 0;
    master_ctx->last_logic_rr_idx = 0;
    master_ctx->last_cow_rr_idx = 0;
    master_ctx->last_dbr_rr_idx = 0;
    master_ctx->last_dbw_rr_idx = 0;
    master_ctx->master_pid = 0;
    master_ctx->ipv4_udp = -1;
    master_ctx->ipv6_udp = -1;
    //----------------------------------------------------------------------
    master_ctx->master_async.async_fd = -1;
    master_ctx->master_pid = getpid();
    //======================================================================
    // Master setup socket udp & timer heartbeat
    //======================================================================
    if (async_create(label, &master_ctx->master_async) != SUCCESS) {
        return FAILURE;
    }
    master_async = &master_ctx->master_async;
    if (async_create_event(label, &master_ctx->shutdown_event_fd->event_id, master_ctx->shutdown_event_fd->event_type) != SUCCESS) {
        return FAILURE;
    }
    if (async_create_inout_event(label, &master_ctx->master_async, &master_ctx->shutdown_event_fd->event_id, master_ctx->shutdown_event_fd->event_type) != SUCCESS) {
        return FAILURE;
    }
    shutdown_event_fd = master_ctx->shutdown_event_fd;
    return SUCCESS;
}
