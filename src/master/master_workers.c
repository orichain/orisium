#include "ipc.h"
#include "master/master.h"
#include "master/worker_ipc_cmds.h"
#include "types.h"
#include "workers/workers.h"

status_t close_worker(const char *label, master_context_t *master_ctx, worker_type_t wot, uint8_t index) {
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (session == NULL) {
        return FAILURE;
    }
    uds_pair_pid_t *upp = session->upp;
    worker_security_t *security = session->security;
    worker_rekeying_t *rekeying = session->rekeying;
    cleanup_oricle_long_double(&master_ctx->oritlsf_pool, session->avgtt);
    cleanup_oricle_double(&master_ctx->oritlsf_pool, session->healthy);
    session->isactive = false;
    session->ishealthy = false;
    session->isready = false;
    memset(security->kem_publickey, 0, KEM_PUBLICKEY_BYTES);
    memset(security->kem_ciphertext, 0, KEM_CIPHERTEXT_BYTES);
    memset(security->kem_sharedsecret, 0, KEM_SHAREDSECRET_BYTES);
    memset(security->aes_key, 0, HASHES_BYTES);
    memset(security->mac_key, 0, HASHES_BYTES);
    memset(security->local_nonce, 0, AES_NONCE_BYTES);
    security->local_ctr = (uint32_t)0;
    memset(security->remote_nonce, 0, AES_NONCE_BYTES);
    security->remote_ctr = (uint32_t)0;
    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&security->kem_publickey);
    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&security->kem_ciphertext);
    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&security->kem_sharedsecret);
    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&security->aes_key);
    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&security->mac_key);
    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&security->local_nonce);
    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&security->remote_nonce);
    security->hello1_rcvd = false;
    security->hello1_ack_sent = false;
    security->hello2_rcvd = false;
    security->hello2_ack_sent = false;
    rekeying->is_rekeying = false;
    ipc_cleanup_protocol_queue(&master_ctx->oritlsf_pool, &rekeying->rekeying_queue_head, &rekeying->rekeying_queue_tail);
    async_delete_event(label, &master_ctx->master_async, &upp->uds[0], EIT_FD);
    CLOSE_UDS(&upp->uds[0]);
    CLOSE_UDS(&upp->uds[1]);
    CLOSE_PID(&upp->pid);
    return SUCCESS;
}

status_t create_socket_pair(const char *label, master_context_t *master_ctx, worker_type_t wot, uint8_t index) {
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (session == NULL) {
        return FAILURE;
    }
    const char *worker_name = get_worker_name(wot);
    uds_pair_pid_t *upp = session->upp;
    worker_security_t *security = session->security;
    worker_rekeying_t *rekeying = session->rekeying;
    upp->uds[0] = 0;
    upp->uds[1] = 0;
    setup_oricle_long_double(session->avgtt, (long double)0);
    setup_oricle_double(session->healthy, (double)100);
    session->isactive = true;
    session->ishealthy = true;
    session->isready = false;
    session->resync_pending = false;
    security->kem_publickey = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &master_ctx->oritlsf_pool,
            KEM_PUBLICKEY_BYTES,
            sizeof(uint8_t)
            );
    security->kem_ciphertext = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &master_ctx->oritlsf_pool,
            KEM_CIPHERTEXT_BYTES,
            sizeof(uint8_t)
            );
    security->kem_sharedsecret = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &master_ctx->oritlsf_pool,
            KEM_SHAREDSECRET_BYTES,
            sizeof(uint8_t)
            );
    security->aes_key = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &master_ctx->oritlsf_pool,
            HASHES_BYTES,
            sizeof(uint8_t)
            );
    security->mac_key = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &master_ctx->oritlsf_pool,
            HASHES_BYTES,
            sizeof(uint8_t)
            );
    security->local_nonce = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &master_ctx->oritlsf_pool,
            AES_NONCE_BYTES,
            sizeof(uint8_t)
            );
    security->remote_nonce = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &master_ctx->oritlsf_pool,
            AES_NONCE_BYTES,
            sizeof(uint8_t)
            );
    security->local_ctr = (uint32_t)0;
    security->remote_ctr = (uint32_t)0;
    security->hello1_rcvd = false;
    security->hello1_ack_sent = false;
    security->hello2_rcvd = false;
    security->hello2_ack_sent = false;
    rekeying->is_rekeying = false;
    rekeying->rekeying_queue_head = NULL;
    rekeying->rekeying_queue_tail = NULL;
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, upp->uds) == -1) {
        LOG_ERROR("%ssocketpair (%s) creation failed: %s", label, worker_name, strerror(errno));
        return FAILURE;
    }
    if (set_nonblocking(label, upp->uds[0]) != SUCCESS) {
        return FAILURE;
    }
    if (set_nonblocking(label, upp->uds[1]) != SUCCESS) {
        return FAILURE;
    }
    LOG_DEBUG("%sCreated UDS pair for %s Worker %d (Master side: %d, Worker side: %d).", label, worker_name, index, upp->uds[0], upp->uds[1]);
    return SUCCESS;
}

void close_master_resource(const char* label, master_context_t *master_ctx, worker_type_t wot, uint8_t index) {
    for (uint8_t ixxxx=0;ixxxx<MAX_SIO_WORKERS;++ixxxx) {
        master_worker_session_t *session = get_master_worker_session(master_ctx, SIO, ixxxx);
        if (session == NULL) {
            continue;
        }
        if (wot != SIO || index != ixxxx) {
            CLOSE_UDS(&session->upp->uds[0]);
            CLOSE_UDS(&session->upp->uds[1]);
            oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->upp);
        }
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->rekeying);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->healthy);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->security);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->metrics);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->avgtt);
        CLOSE_ET_BUFFER(&master_ctx->oritlsf_pool, &session->buffer);
    }
    for (uint8_t ixxxx=0;ixxxx<MAX_LOGIC_WORKERS;++ixxxx) {
        master_worker_session_t *session = get_master_worker_session(master_ctx, LOGIC, ixxxx);
        if (session == NULL) {
            continue;
        }
        if (wot != LOGIC || index != ixxxx) {
            CLOSE_UDS(&session->upp->uds[0]);
            CLOSE_UDS(&session->upp->uds[1]);
            oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->upp);
        }
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->rekeying);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->healthy);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->security);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->metrics);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->avgtt);
        CLOSE_ET_BUFFER(&master_ctx->oritlsf_pool, &session->buffer);
    }
    for (uint8_t ixxxx=0;ixxxx<MAX_COW_WORKERS;++ixxxx) {
        master_worker_session_t *session = get_master_worker_session(master_ctx, COW, ixxxx);
        if (session == NULL) {
            continue;
        }
        if (wot != COW || index != ixxxx) {
            CLOSE_UDS(&session->upp->uds[0]);
            CLOSE_UDS(&session->upp->uds[1]);
            oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->upp);
        }
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->rekeying);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->healthy);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->security);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->metrics);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->avgtt);
        CLOSE_ET_BUFFER(&master_ctx->oritlsf_pool, &session->buffer);
    }
    for (uint8_t ixxxx=0;ixxxx<MAX_DBR_WORKERS;++ixxxx) {
        master_worker_session_t *session = get_master_worker_session(master_ctx, DBR, ixxxx);
        if (session == NULL) {
            continue;
        }
        if (wot != DBR || index != ixxxx) {
            CLOSE_UDS(&session->upp->uds[0]);
            CLOSE_UDS(&session->upp->uds[1]);
            oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->upp);
        }
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->rekeying);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->healthy);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->security);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->metrics);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->avgtt);
        CLOSE_ET_BUFFER(&master_ctx->oritlsf_pool, &session->buffer);
    }
    for (uint8_t ixxxx=0;ixxxx<MAX_DBW_WORKERS;++ixxxx) {
        master_worker_session_t *session = get_master_worker_session(master_ctx, DBW, ixxxx);
        if (session == NULL) {
            continue;
        }
        if (wot != DBW || index != ixxxx) {
            CLOSE_UDS(&session->upp->uds[0]);
            CLOSE_UDS(&session->upp->uds[1]);
            oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->upp);
        }
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->rekeying);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->healthy);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->security);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->metrics);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&session->avgtt);
        CLOSE_ET_BUFFER(&master_ctx->oritlsf_pool, &session->buffer);
    }
    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->sio_c_session);
    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->cow_c_session);
    CLOSE_FD(&master_ctx->ipv4_udp);
    CLOSE_FD(&master_ctx->ipv6_udp);
    CLOSE_EVENT_ID(&master_ctx->oritlsf_pool, &master_ctx->shutdown_event_fd);
#if defined(__linux__)
    /* Close only the child's copy; the parent still needs its epoll registration. */
    async_timer_close(label, &master_ctx->master_async, &master_ctx->check_healthy_timer);
#endif
    CLOSE_FD(&master_ctx->master_async.async_fd);
}

status_t setup_fork_worker(const char* label, master_context_t *master_ctx, worker_type_t wot, uint8_t index) {
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (session == NULL) {
        return FAILURE;
    }
    const char *worker_name = get_worker_name(wot);
    /* The child and the master's metrics must start with the same delay. */
    const double max_initial_delay_ms = (double)WORKER_HEARTBEAT_INTERVAL * 1000.0;
    double initial_delay_ms = (double)(int)wot * index * INITIAL_MILISECONDS_PER_UNIT;
    if (initial_delay_ms > max_initial_delay_ms) {
        initial_delay_ms = max_initial_delay_ms;
    }
    session->upp->pid = fork();
    if (session->upp->pid == -1) {
        LOG_ERROR("%sfork (%s): %s", label, worker_name, strerror(errno));
        return FAILURE;
    } else if (session->upp->pid == 0) {
        CLOSE_UDS(&session->upp->uds[0]);
        close_master_resource(label, master_ctx, wot, index);
        worker_type_t x_wot = wot;
        uint8_t x_index = index;
        double x_initial_delay_ms = initial_delay_ms;
        int *master_uds_fd = &session->upp->uds[1];
        switch (wot) {
            case SIO: {
                          run_sio_worker(&x_wot, &x_index, &x_initial_delay_ms, master_uds_fd);
                          exit(EXIT_SUCCESS);
                      }
            case LOGIC: {
                            run_logic_worker(&x_wot, &x_index, &x_initial_delay_ms, master_uds_fd);
                            exit(EXIT_SUCCESS);
                        }
            case COW: {
                          run_cow_worker(&x_wot, &x_index, &x_initial_delay_ms, master_uds_fd);
                          exit(EXIT_SUCCESS);
                      }
            case DBR: {
                          run_dbr_worker(&x_wot, &x_index, &x_initial_delay_ms, master_uds_fd);
                          exit(EXIT_SUCCESS);
                      }
            case DBW: {
                          run_dbw_worker(&x_wot, &x_index, &x_initial_delay_ms, master_uds_fd);
                          exit(EXIT_SUCCESS);
                      }
            default:
                      return FAILURE;
        }
    } else {
        CLOSE_UDS(&session->upp->uds[1]);
        //======================================================================
        // Hitung delay start dan inisialisasi metrics
        //======================================================================
        session->task_count = (uint16_t)0;
        initialize_metrics(label, session->metrics, initial_delay_ms);
        //======================================================================
        async_create_inout_event(
                label,
                &master_ctx->master_async,
                &session->upp->uds[0],
                EIT_FD
                );
        LOG_DEBUG("%sForked %s Worker %d (PID %d).", label, worker_name, index, session->upp->pid);
    }
    return SUCCESS;
}

void cleanup_workers(const char *label, master_context_t *master_ctx) {
    LOG_INFO("[Master]: Performing cleanup...");
    for (int i = 0; i < MAX_SIO_WORKERS; ++i) {
        close_worker(label, master_ctx, SIO, i);
    }
    for (int i = 0; i < MAX_LOGIC_WORKERS; ++i) {
        close_worker(label, master_ctx, LOGIC, i);
    }
    for (int i = 0; i < MAX_COW_WORKERS; ++i) {
        close_worker(label, master_ctx, COW, i);
    }
    for (int i = 0; i < MAX_DBR_WORKERS; ++i) {
        close_worker(label, master_ctx, DBR, i);
    }
    for (int i = 0; i < MAX_DBW_WORKERS; ++i) {
        close_worker(label, master_ctx, DBW, i);
    }
    LOG_INFO("[Master]: Cleanup complete.");
}

status_t setup_workers(const char *label, master_context_t *master_ctx) {
    for (int index = 0; index < MAX_SIO_WORKERS; ++index) {
        if (create_socket_pair(label, master_ctx, SIO, index) != SUCCESS) {
            return FAILURE;
        }
    }
    for (int index = 0; index < MAX_LOGIC_WORKERS; ++index) {
        if (create_socket_pair(label, master_ctx, LOGIC, index) != SUCCESS) {
            return FAILURE;
        }
    }
    for (int index = 0; index < MAX_COW_WORKERS; ++index) {
        if (create_socket_pair(label, master_ctx, COW, index) != SUCCESS) {
            return FAILURE;
        }
    }
    for (int index = 0; index < MAX_DBR_WORKERS; ++index) {
        if (create_socket_pair(label, master_ctx, DBR, index) != SUCCESS) {
            return FAILURE;
        }
    }
    for (int index = 0; index < MAX_DBW_WORKERS; ++index) {
        if (create_socket_pair(label, master_ctx, DBW, index) != SUCCESS) {
            return FAILURE;
        }
    }
    for (uint8_t index = 0; index < MAX_SIO_WORKERS; ++index) {
        if (setup_fork_worker(label, master_ctx, SIO, index) != SUCCESS) {
            return FAILURE;
        }
    }
    for (uint8_t index = 0; index < MAX_LOGIC_WORKERS; ++index) {
        if (setup_fork_worker(label, master_ctx, LOGIC, index) != SUCCESS) {
            return FAILURE;
        }
    }
    for (uint8_t index = 0; index < MAX_COW_WORKERS; ++index) {
        if (setup_fork_worker(label, master_ctx, COW, index) != SUCCESS) {
            return FAILURE;
        }
    }
    for (uint8_t index = 0; index < MAX_DBR_WORKERS; ++index) {
        if (setup_fork_worker(label, master_ctx, DBR, index) != SUCCESS) {
            return FAILURE;
        }
    }
    for (uint8_t index = 0; index < MAX_DBW_WORKERS; ++index) {
        if (setup_fork_worker(label, master_ctx, DBW, index) != SUCCESS) {
            return FAILURE;
        }
    }
    return SUCCESS;
}

static void cleanup_worker_c_sessions(const char *label, master_context_t *master_ctx, worker_type_t wot, uint8_t index) {
    if (wot == COW) {
        for (uint8_t slot = 0; slot < MAX_CONNECTION_PER_COW_WORKER; ++slot) {
            master_cow_c_session_t *session = &master_ctx->cow_c_session[(index * MAX_CONNECTION_PER_COW_WORKER) + slot];
            if (!session->in_use) continue;
            if (session->logic_index < MAX_LOGIC_WORKERS &&
                    (session->connection_type == CCN_AB_TIMESYNC || session->connection_type == CDCN_AB_TIMESYNC)) {
                const ipc_master_logic_idconn_t idconn = {
                    .operation_type = IOP_DELETE_TIMEOUT,
                    .connection_type = session->connection_type,
                    .id_connection = session->id_connection,
                    .remote_addr = session->remote_addr,
                    .src_wot = COW,
                    .src_index = index,
                    .src_session_index = slot,
                };
                if (master_logic_idconn(label, master_ctx, session->logic_index, &idconn) != SUCCESS) {
                    LOG_ERROR("%sFailed to notify LOGIC %u about removed Id Connection %llu.", label,
                            (unsigned)session->logic_index, (unsigned long long)session->id_connection);
                }
            }
            *session = (master_cow_c_session_t){
                .cow_index = 0xff,
                .logic_index = 0xff,
                .in_use = false,
                .in_secure = false,
                .connection_type = CCN_UNKNOWN,
                .id_connection = UINT64_MAX,
            };
        }
    } else if (wot == SIO) {
        for (uint8_t slot = 0; slot < MAX_CONNECTION_PER_SIO_WORKER; ++slot) {
            master_sio_c_session_t *session = &master_ctx->sio_c_session[(index * MAX_CONNECTION_PER_SIO_WORKER) + slot];
            if (!session->in_use) continue;
            *session = (master_sio_c_session_t){
                .sio_index = 0xff,
                .in_use = false,
                .in_secure = false,
                .id_connection = UINT64_MAX,
            };
        }
    }
}

status_t recreate_worker(const char *label, master_context_t *master_ctx, worker_type_t wot, uint8_t index) {
    if (close_worker(label, master_ctx, wot, index) != SUCCESS) {
        return FAILURE;
    }
    cleanup_worker_c_sessions(label, master_ctx, wot, index);
    if (create_socket_pair(label, master_ctx, wot, index) != SUCCESS) {
        return FAILURE;
    }
    if (setup_fork_worker(label, master_ctx, wot, index) != SUCCESS) {
        return FAILURE;
    }
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (session == NULL) {
        return FAILURE;
    }
    session->resync_pending = true;
    if (master_worker_info(label, master_ctx, wot, index, IT_READY) != SUCCESS) {
        return FAILURE;
    }
    return SUCCESS;
}

status_t restore_worker_state(const char *label, master_context_t *master_ctx, worker_type_t wot, uint8_t index) {
    master_worker_session_t *session = get_master_worker_session(master_ctx, wot, index);
    if (!session || !session->resync_pending) {
        return SUCCESS;
    }
    if (master_worker_info_jabatan(label, master_ctx, wot, index, master_ctx->jabatan) != SUCCESS) {
        LOG_ERROR("%sFailed to restore Jabatan to %s %u.", label, get_worker_name(wot), (unsigned)index);
        return FAILURE;
    }
    if (wot == LOGIC) {
        for (const orilink_ab_queue_t *entry = master_ctx->orilink_ab_queue_head; entry; entry = entry->next) {
            const uint16_t retry_len = entry->retry->kalman_calibration_samples ? entry->retry->kalman_initialized_count : 0;
            const uint16_t rtt_len = entry->rtt->kalman_calibration_samples ? entry->rtt->kalman_initialized_count : 0;
            ipc_master_logic_listab_t *update = oritlsf_calloc(__FILE__, __LINE__, &master_ctx->oritlsf_pool, 1,
                    sizeof(*update) + ((size_t)retry_len + (size_t)rtt_len) * sizeof(double));
            if (!update) {
                return FAILURE;
            }
            update->operation_type = LOP_ADD;
            update->id_connection = entry->id_connection;
            update->remote_addr = entry->remote_addr;
            update->try_count = entry->metrics->try_count;
            update->rtt = entry->metrics->rtt;
            update->retry_first_check = entry->retry->first_check;
            update->retry_kalman_initialized_count = entry->retry->kalman_initialized_count;
            update->retry_initial_value = entry->retry->initial_value;
            update->retry_temp_ewma_value = entry->retry->temp_ewma_value;
            update->retry_value_prediction = entry->retry->value_prediction;
            update->rtt_first_check = entry->rtt->first_check;
            update->rtt_kalman_initialized_count = entry->rtt->kalman_initialized_count;
            update->rtt_initial_value = entry->rtt->initial_value;
            update->rtt_temp_ewma_value = entry->rtt->temp_ewma_value;
            update->rtt_value_prediction = entry->rtt->value_prediction;
            update->retry_samples_len = retry_len;
            update->rtt_samples_len = rtt_len;
            if (retry_len) {
                memcpy(update->kalman_calibration_samples, entry->retry->kalman_calibration_samples, (size_t)retry_len * sizeof(double));
            }
            if (rtt_len) {
                memcpy(ipc_master_logic_listab_rtt_samples(update), entry->rtt->kalman_calibration_samples, (size_t)rtt_len * sizeof(double));
            }
            status_t restore_status = master_logic_listab(label, master_ctx, index, update);
            oritlsf_free(&master_ctx->oritlsf_pool, (void **)&update);
            if (restore_status != SUCCESS) {
                LOG_ERROR("%sFailed to restore LISTAB to LOGIC %u.", label, (unsigned)index);
                return FAILURE;
            }
        }
        if (master_logic_timesync(label, master_ctx, index) != SUCCESS) {
            LOG_ERROR("%sFailed to restore TIMESYNC to LOGIC %u.", label, (unsigned)index);
            return FAILURE;
        }
    }
    session->resync_pending = false;
    LOG_INFO("%sRestored state for %s %u.", label, get_worker_name(wot), (unsigned)index);
    return SUCCESS;
}
