void run_master(const char *label, master_context_t *master_ctx) {
    if (setup_workers(label, master_ctx) != SUCCESS) goto exit;
    master_workers_info(label, master_ctx, IT_READY);
    while (!master_ctx->shutdown_requested) {
        int_status_t snfds = async_wait(label, &master_ctx->master_async);
        if (snfds.status != SUCCESS) {
            if (snfds.status == FAILURE_EBADF) {
                master_ctx->shutdown_requested = 1;
            }
            continue;
        }
        for (int n = 0; n < snfds.r_int; ++n) {
            if (master_ctx->shutdown_requested) {
                break;
            }
            if (async_timer_matches(&master_ctx->master_async, &master_ctx->check_healthy_timer, n)) {
                handle_master_timer_event(label, master_ctx, n);
                continue;
            }
            int_status_t fd_status = async_getfd(label, &master_ctx->master_async, n);
            if (fd_status.status != SUCCESS) continue;
            int current_fd = fd_status.r_int;
            uint32_t_status_t events_status = async_getevents(label, &master_ctx->master_async, n);
            if (events_status.status != SUCCESS) continue;
            uint32_t current_events = events_status.r_uint32_t;
            if (current_fd == master_ctx->shutdown_event_fd->event_id) {
                if (async_event_is_IN(current_events)) {
                    et_result_t retr;
                    retr.failure = false;
                    retr.partial = true;
                    retr.event_type = EIT_FD;
                    retr.status = FAILURE;
                    do {
                        retr = async_read_event(&master_ctx->oritlsf_pool, master_ctx->shutdown_event_fd);
                        if (!retr.failure) {
                            if (!retr.partial) {
                                LOG_INFO("%sSIGINT received. Initiating graceful shutdown...", label);
                                master_ctx->shutdown_requested = 1;
                                master_workers_info(label, master_ctx,IT_SHUTDOWN);
                                if (retr.event_type == EIT_FD) oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->shutdown_event_fd->buffer->buffer_in);
                                master_ctx->shutdown_event_fd->buffer->in_size_tb = 0;
                                master_ctx->shutdown_event_fd->buffer->in_size_c = 0;
                            }
                        }
                    } while (retr.status == SUCCESS && retr.event_type == EIT_FD);
                }
                if (async_event_is_OUT(current_events)) {
                    if (master_ctx->shutdown_event_fd->buffer->out_size_tb != 0) {
                        et_result_t wetr = async_write_event(&master_ctx->oritlsf_pool, &master_ctx->master_async, master_ctx->shutdown_event_fd, true);
                        if (!wetr.failure) {
                            if (!wetr.partial) {
                                oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->shutdown_event_fd->buffer->buffer_out);
                                master_ctx->shutdown_event_fd->buffer->out_size_tb = 0;
                                master_ctx->shutdown_event_fd->buffer->out_size_c = 0;
                            }
                        }
                    }
                }
                continue;
            } else if (current_fd == master_ctx->ipv4_udp) {
                if (async_event_is_ERR(current_events)) {
                    CLOSE_FD(&master_ctx->ipv4_udp);
                } else {
                    if (async_event_is_IN(current_events)) {
                        if (handle_master_ipv4_udp_sock_event(label, master_ctx) != SUCCESS) {
                            continue;
                        }
                    }
                }
            } else if (current_fd == master_ctx->ipv6_udp) {
                if (async_event_is_ERR(current_events)) {
                    CLOSE_FD(&master_ctx->ipv6_udp);
                } else {
                    if (async_event_is_IN(current_events)) {
                        if (handle_master_ipv6_udp_sock_event(label, master_ctx) != SUCCESS) {
                            continue;
                        }
                    }
                }
            } else {
                bool event_founded_in_uds = false;
                worker_type_t wot = UNKNOWN;
                uint8_t index = 0xff;
                int *file_descriptor;
                et_buffer_t *buffer;
                for (uint8_t i = 0; i < MAX_SIO_WORKERS; ++i) {
                    master_worker_session_t *session = get_master_worker_session(master_ctx, SIO, i);
                    if (session == NULL) {
                        continue;
                    }
                    if (current_fd == session->upp->uds[0]) {
                        wot = SIO;
                        index = i;
                        file_descriptor = &session->upp->uds[0];
                        buffer = session->buffer;
                        event_founded_in_uds = true;
                        break;
                    }
                }
                if (!event_founded_in_uds) {
                    for (uint8_t i = 0; i < MAX_LOGIC_WORKERS; ++i) {
                        master_worker_session_t *session = get_master_worker_session(master_ctx, LOGIC, i);
                        if (session == NULL) {
                            continue;
                        }
                        if (current_fd == session->upp->uds[0]) {
                            wot = LOGIC;
                            index = i;
                            file_descriptor = &session->upp->uds[0];
                            buffer = session->buffer;
                            event_founded_in_uds = true;
                            break;
                        }
                    }
                }
                if (!event_founded_in_uds) {
                    for (uint8_t i = 0; i < MAX_COW_WORKERS; ++i) {
                        master_worker_session_t *session = get_master_worker_session(master_ctx, COW, i);
                        if (session == NULL) {
                            continue;
                        }
                        if (current_fd == session->upp->uds[0]) {
                            wot = COW;
                            index = i;
                            file_descriptor = &session->upp->uds[0];
                            buffer = session->buffer;
                            event_founded_in_uds = true;
                            break;
                        }
                    }
                }
                if (!event_founded_in_uds) {
                    for (uint8_t i = 0; i < MAX_DBR_WORKERS; ++i) {
                        master_worker_session_t *session = get_master_worker_session(master_ctx, DBR, i);
                        if (session == NULL) {
                            continue;
                        }
                        if (current_fd == session->upp->uds[0]) {
                            wot = DBR;
                            index = i;
                            file_descriptor = &session->upp->uds[0];
                            buffer = session->buffer;
                            event_founded_in_uds = true;
                            break;
                        }
                    }
                }
                if (!event_founded_in_uds) {
                    for (uint8_t i = 0; i < MAX_DBW_WORKERS; ++i) {
                        master_worker_session_t *session = get_master_worker_session(master_ctx, DBW, i);
                        if (session == NULL) {
                            continue;
                        }
                        if (current_fd == session->upp->uds[0]) {
                            wot = DBW;
                            index = i;
                            file_descriptor = &session->upp->uds[0];
                            buffer = session->buffer;
                            event_founded_in_uds = true;
                            break;
                        }
                    }
                }
                if (event_founded_in_uds) {
                    if (async_event_is_HUP(current_events) ||
                            async_event_is_ERR(current_events) ||
                            async_event_is_RDHUP(current_events))
                    {
                        if (handle_master_ipc_closed_event(label, master_ctx, wot, index, file_descriptor) != SUCCESS) {
                            continue;
                        }
                        if (recreate_worker(label, master_ctx, wot, index) != SUCCESS) {
                            continue;
                        }
                        continue;
                    } else {
                        if (async_event_is_IN(current_events)) {
                            status_t hie_rslt = handle_master_ipc_event(label, master_ctx, file_descriptor, buffer);
                            //----------------------------------------------------------------------
                            // All Worker Ready To Comunication In Secure Encription
                            //----------------------------------------------------------------------
                            if (hie_rslt == SUCCESS_WRKSRDY) {
                                if (!master_ctx->is_rekeying) {
                                    uint64_t_status_t rt = get_monotonic_time_ns(label);
                                    uint64_t now_ns = rt.r_uint64_t;
                                    for (int i = 0; i < MAX_SIO_WORKERS; ++i) {
                                        worker_metrics_t *metrics = master_ctx->sio_session[i].metrics;
                                        metrics->last_checkhealthy = now_ns;
                                        metrics->count_ack = (double)0;
                                        metrics->hb_interval = (double)0;
                                        metrics->sum_hb_interval = metrics->hb_interval;
                                    }
                                    for (int i = 0; i < MAX_LOGIC_WORKERS; ++i) {
                                        worker_metrics_t *metrics = master_ctx->logic_session[i].metrics;
                                        metrics->last_checkhealthy = now_ns;
                                        metrics->count_ack = (double)0;
                                        metrics->hb_interval = (double)0;
                                        metrics->sum_hb_interval = metrics->hb_interval;
                                    }
                                    for (int i = 0; i < MAX_COW_WORKERS; ++i) {
                                        worker_metrics_t *metrics = master_ctx->cow_session[i].metrics;
                                        metrics->last_checkhealthy = now_ns;
                                        metrics->count_ack = (double)0;
                                        metrics->hb_interval = (double)0;
                                        metrics->sum_hb_interval = metrics->hb_interval;
                                    }
                                    for (int i = 0; i < MAX_DBR_WORKERS; ++i) {
                                        worker_metrics_t *metrics = master_ctx->dbr_session[i].metrics;
                                        metrics->last_checkhealthy = now_ns;
                                        metrics->count_ack = (double)0;
                                        metrics->hb_interval = (double)0;
                                        metrics->sum_hb_interval = metrics->hb_interval;
                                    }
                                    for (int i = 0; i < MAX_DBW_WORKERS; ++i) {
                                        worker_metrics_t *metrics = master_ctx->dbw_session[i].metrics;
                                        metrics->last_checkhealthy = now_ns;
                                        metrics->count_ack = (double)0;
                                        metrics->hb_interval = (double)0;
                                        metrics->sum_hb_interval = metrics->hb_interval;
                                    }
                                    if (arm_master_check_healthy_timer(label, master_ctx) != SUCCESS) {
                                        LOG_INFO("%sGagal async_create_timerfd hb checker. Initiating graceful shutdown...", label);
                                        master_ctx->shutdown_requested = 1;
                                        master_workers_info(label, master_ctx, IT_SHUTDOWN);
                                        continue;
                                    }
                                    uint8_t worker_index = select_best_worker(label, master_ctx, LOGIC);
                                    if (worker_index == 0xff) {
                                        LOG_ERROR("%sFailed to select an LOGIC worker for new task. Initiating graceful shutdown...", label);
                                        master_ctx->shutdown_requested = 1;
                                        master_workers_info(label, master_ctx, IT_SHUTDOWN);
                                        continue;
                                    }
                                    if (new_task_metrics(label, master_ctx, LOGIC, worker_index) != SUCCESS) {
                                        LOG_ERROR("%sFailed to input new task in LOGIC %d metrics. Initiating graceful shutdown...", label, worker_index);
                                        master_ctx->shutdown_requested = 1;
                                        master_workers_info(label, master_ctx, IT_SHUTDOWN);
                                        continue;
                                    }
                                    if (master_worker_info(label, master_ctx, LOGIC, worker_index, IT_AWKSRDY) != SUCCESS) {
                                        LOG_ERROR("%sFailed to infoing AWKSRDY to LOGIC %d. Initiating graceful shutdown...", label, worker_index);
                                        master_ctx->shutdown_requested = 1;
                                        master_workers_info(label, master_ctx, IT_SHUTDOWN);
                                        continue;
                                    }
                                    /*
                                       for (int ic = 0; ic < master_ctx->bootstrap_nodes.len; ic++) {
                                       uint8_t worker_index = select_best_worker(label, master_ctx, COW);
                                       if (worker_index == 0xff) {
                                       LOG_ERROR("%sFailed to select an COW worker for new task. Initiating graceful shutdown...", label);
                                       master_ctx->shutdown_requested = 1;
                                       master_workers_info(label, master_ctx, IT_SHUTDOWN);
                                       continue;
                                       }
                                       uint8_t slot_found = 0xff;
                                       for(uint8_t i = 0; i < MAX_CONNECTION_PER_COW_WORKER; ++i) {
                                       if(!master_ctx->cow_c_session[(worker_index * MAX_CONNECTION_PER_COW_WORKER) + i].in_use) {
                                       master_ctx->cow_c_session[(worker_index * MAX_CONNECTION_PER_COW_WORKER) + i].cow_index = worker_index;
                                       master_ctx->cow_c_session[(worker_index * MAX_CONNECTION_PER_COW_WORKER) + i].in_use = true;
                                       slot_found = i;
                                       break;
                                       }
                                       }
                                       if (slot_found == 0xff) {
                                       LOG_ERROR("%sWARNING: No free session slots in cow-%d sessions. Initiating graceful shutdown...", label, worker_index);
                                       master_ctx->shutdown_requested = 1;
                                       master_workers_info(label, master_ctx, IT_SHUTDOWN);
                                       continue;
                                       }
                                       if (new_task_metrics(label, master_ctx, COW, worker_index) != SUCCESS) {
                                       LOG_ERROR("%sFailed to input new task in COW %d metrics. Initiating graceful shutdown...", label, worker_index);
                                       master_ctx->shutdown_requested = 1;
                                       master_workers_info(label, master_ctx, IT_SHUTDOWN);
                                       continue;
                                       }
                                       uint64_t *id_connection = &master_ctx->cow_c_session[(worker_index * MAX_CONNECTION_PER_COW_WORKER) + slot_found].id_connection;
                                       struct sockaddr_in6 *remote_addr = &master_ctx->cow_c_session[(worker_index * MAX_CONNECTION_PER_COW_WORKER) + slot_found].remote_addr;
                                       if (generate_uint64_t_id(label, id_connection) != SUCCESS) goto exit;
                                       memcpy(remote_addr, &master_ctx->bootstrap_nodes.addr[ic], sizeof(struct sockaddr_in6));
                                       if (master_cow_connect(label, master_ctx, remote_addr, worker_index, slot_found, *id_connection) != SUCCESS) goto exit;
                                       }
                                       if (setup_master_socket_udp(label, master_ctx) != SUCCESS) {
                                       LOG_ERROR("%sFailed to setup_master_socket_udp. Initiating graceful shutdown...", label);
                                       master_ctx->shutdown_requested = 1;
                                       master_workers_info(label, master_ctx, IT_SHUTDOWN);
                                       continue;
                                       }
                                       if (async_create_in_event(label, &master_ctx->master_async, &master_ctx->ipv4_udp) != SUCCESS) {
                                       LOG_ERROR("%sFailed to async_create_inout_event socket_udp. Initiating graceful shutdown...", label);
                                       master_ctx->shutdown_requested = 1;
                                       master_workers_info(label, master_ctx, IT_SHUTDOWN);
                                       continue;
                                       }
                                       if (async_create_in_event(label, &master_ctx->master_async, &master_ctx->ipv6_udp) != SUCCESS) {
                                       LOG_ERROR("%sFailed to async_create_inout_event socket_udp. Initiating graceful shutdown...", label);
                                       master_ctx->shutdown_requested = 1;
                                       master_workers_info(label, master_ctx, IT_SHUTDOWN);
                                       continue;
                                       }
                                       LOG_INFO("%sPID %d UDP Server listening on port %d.", label, master_ctx->master_pid, master_ctx->listen_port);
                                       */
                                } else {
                                    master_ctx->is_rekeying = false;
                                }
                                continue;
                            } else {
                                continue;
                            }
                        }
                        if (async_event_is_OUT(current_events)) {
                            et_result_t wetr = write_ipc_protocol_message(
                                    &master_ctx->oritlsf_pool,
                                    file_descriptor,
                                    buffer,
                                    0,
                                    NULL,
                                    true
                                    );
                            if (!wetr.failure) {
                                if (!wetr.partial) {
                                    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&buffer->buffer_out);
                                    buffer->out_size_tb = 0;
                                    buffer->out_size_c = 0;
                                }
                            }
                        }
                    }
                }
                continue;
            }
        }
    }
    //======================================================================
    // Cleanup
    //======================================================================
exit:
    cleanup_workers(label, master_ctx);
}
