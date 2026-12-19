#include "ipc.h"
#include "master/master.h"
#include "master/worker_ipc_cmds.h"
#include "orilink/ab_queue.h"
#include "types.h"

status_t handle_master_ipc_info(const char *label, master_context_t *master_ctx, worker_type_t rcvd_wot, uint8_t rcvd_index, worker_security_t *security, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(label, &master_ctx->oritlsf_pool,
                                                                  security->aes_key, security->remote_nonce, &security->remote_ctr,
                                                                  (uint8_t*)ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
                                                                  );
    if (deserialized_ircvdi.status != SUCCESS) {
        LOG_ERROR("%sipc_deserialize gagal dengan status %d.", label, deserialized_ircvdi.status);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return deserialized_ircvdi.status;
    } else {
        LOG_DEBUG("%sipc_deserialize BERHASIL.", label);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    }
    ipc_protocol_t* received_protocol = deserialized_ircvdi.r_ipc_protocol_t;
    ipc_worker_master_info_t *iinfoi = received_protocol->payload.ipc_worker_master_info;
    switch (iinfoi->flag) {
        case IT_TIMEOUT: {
            if (calculate_avgtt(label, master_ctx, rcvd_wot, rcvd_index) != SUCCESS) {
                CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                return FAILURE;
            }
            switch (rcvd_wot) {
                case SIO: {
                    if (iinfoi->session_index >= MAX_CONNECTION_PER_SIO_WORKER) {
                        LOG_ERROR("%sIndeks sesi %s %d di luar batas.", label, get_worker_name(rcvd_wot), iinfoi->session_index);
                        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                        return FAILURE;
                    }
                    master_ctx->sio_c_session[(rcvd_index * MAX_CONNECTION_PER_SIO_WORKER) + iinfoi->session_index].sio_index = 0xff;
                    master_ctx->sio_c_session[(rcvd_index * MAX_CONNECTION_PER_SIO_WORKER) + iinfoi->session_index].in_use = false;
                    master_ctx->sio_c_session[(rcvd_index * MAX_CONNECTION_PER_SIO_WORKER) + iinfoi->session_index].in_secure = false;
                    break;
                }
                case COW: {
                    if (iinfoi->session_index >= MAX_CONNECTION_PER_COW_WORKER) {
                        LOG_ERROR("%sIndeks sesi %s %d di luar batas.", label, get_worker_name(rcvd_wot), iinfoi->session_index);
                        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                        return FAILURE;
                    }
                    master_cow_c_session_t *cow_session = &master_ctx->cow_c_session[(rcvd_index * MAX_CONNECTION_PER_COW_WORKER) + iinfoi->session_index];
                    if (cow_session->in_use && cow_session->connection_type == CCN_AB_TIMESYNC) {
                        uint8_t logic_index = select_best_worker(label, master_ctx, LOGIC);
                        if (logic_index >= MAX_LOGIC_WORKERS) {
                            LOG_WARN("%sNo LOGIC worker available for Id Connection notification.", label);
                        } else {
                            const ipc_master_logic_idconn_t idconn = {
                                .operation_type = IOP_DELETE_TIMEOUT,
                                .connection_type = cow_session->connection_type,
                                .id_connection = cow_session->id_connection,
                                .remote_addr = cow_session->remote_addr,
                                .src_wot = COW,
                                .src_index = rcvd_index,
                                .src_session_index = iinfoi->session_index,
                            };
                            if (new_task_metrics(label, master_ctx, LOGIC, logic_index) != SUCCESS) {
                                LOG_ERROR("%sFailed to input new task in LOGIC %u metrics.", label, (unsigned)logic_index);
                            }
                            if (master_logic_idconn(label, master_ctx, logic_index, &idconn) != SUCCESS) {
                                LOG_ERROR("%sFailed to notify LOGIC %u about deleted Id Connection %llu.",
                                        label, (unsigned)logic_index, (unsigned long long)cow_session->id_connection);
                            }
                        }
                    }
                    cow_session->cow_index = 0xff;
                    cow_session->logic_index = 0xff;
                    cow_session->in_use = false;
                    cow_session->in_secure = false;
                    break;
                }
                default:
                    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                    return FAILURE;
            }
            break;
        }
        case IT_SECURE: {
            switch (rcvd_wot) {
                case SIO: {
                    if (iinfoi->session_index >= MAX_CONNECTION_PER_SIO_WORKER) {
                        LOG_ERROR("%sIndeks sesi %s %d di luar batas.", label, get_worker_name(rcvd_wot), iinfoi->session_index);
                        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                        return FAILURE;
                    }
                    master_ctx->sio_c_session[(rcvd_index * MAX_CONNECTION_PER_SIO_WORKER) + iinfoi->session_index].in_secure = true;
                    break;
                }
                case COW: {
                    if (iinfoi->session_index >= MAX_CONNECTION_PER_COW_WORKER) {
                        LOG_ERROR("%sIndeks sesi %s %d di luar batas.", label, get_worker_name(rcvd_wot), iinfoi->session_index);
                        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                        return FAILURE;
                    }
                    master_cow_c_session_t *cow_session = &master_ctx->cow_c_session[(rcvd_index * MAX_CONNECTION_PER_COW_WORKER) + iinfoi->session_index];
                    if (cow_session->in_use && !cow_session->in_secure &&
                        cow_session->connection_type == CCN_AB_TIMESYNC) {
                        uint8_t logic_index = select_best_worker(label, master_ctx, LOGIC);
                        if (logic_index >= MAX_LOGIC_WORKERS) {
                            LOG_WARN("%sNo LOGIC worker available for Id Connection notification.", label);
                        } else {
                            const ipc_master_logic_idconn_t idconn = {
                                .operation_type = IOP_ADD,
                                .connection_type = cow_session->connection_type,
                                .id_connection = cow_session->id_connection,
                                .remote_addr = cow_session->remote_addr,
                                .src_wot = COW,
                                .src_index = rcvd_index,
                                .src_session_index = iinfoi->session_index,
                            };
                            if (new_task_metrics(label, master_ctx, LOGIC, logic_index) != SUCCESS) {
                                LOG_ERROR("%sFailed to input new task in LOGIC %u metrics.", label, (unsigned)logic_index);
                            }
                            if (master_logic_idconn(label, master_ctx, logic_index, &idconn) != SUCCESS) {
                                LOG_ERROR("%sFailed to notify LOGIC %u about Id Connection %llu.",
                                        label, (unsigned)logic_index, (unsigned long long)cow_session->id_connection);
                            }
                        }
                    }
                    cow_session->in_secure = true;
                    break;
                }
                default:
                    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                    return FAILURE;
            }
            break;
        }
        case IT_DISCONNECT: {
            if (calculate_avgtt(label, master_ctx, rcvd_wot, rcvd_index) != SUCCESS) {
                CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                return FAILURE;
            }
            if (rcvd_wot == COW) {
                if (iinfoi->session_index >= MAX_CONNECTION_PER_COW_WORKER) { CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol); return FAILURE; }
                master_cow_c_session_t *cow_session = &master_ctx->cow_c_session[(rcvd_index * MAX_CONNECTION_PER_COW_WORKER) + iinfoi->session_index];
                if (cow_session->in_use) {
                    for (uint16_t i = 0; i < MAX_MASTER_SIO_SESSIONS; ++i) {
                        master_sio_c_session_t *sio_session = &master_ctx->sio_c_session[i];
                        if (sio_session->in_use && sio_session->id_connection == cow_session->id_connection &&
                            sockaddr_equal((const struct sockaddr *)&sio_session->remote_addr, (const struct sockaddr *)&cow_session->remote_addr)) {
                            sio_session->sio_index = 0xff; sio_session->in_use = false; sio_session->in_secure = false; break;
                        }
                    }
                    uint8_t logic_index = select_best_worker(label, master_ctx, LOGIC);
                    if (logic_index < MAX_LOGIC_WORKERS) {
                        const ipc_master_logic_idconn_t idconn = { .operation_type = IOP_DELETE, .connection_type = CDCN_AB_TIMESYNC, .id_connection = cow_session->id_connection, .remote_addr = cow_session->remote_addr, .src_wot = COW, .src_index = rcvd_index, .src_session_index = iinfoi->session_index };
                        if (master_logic_idconn(label, master_ctx, logic_index, &idconn) != SUCCESS) LOG_ERROR("%sFailed to notify LOGIC %u about ended Id Connection %llu.", label, (unsigned)logic_index, (unsigned long long)cow_session->id_connection);
                    }
                    cow_session->cow_index = 0xff; cow_session->logic_index = 0xff; cow_session->in_use = false; cow_session->in_secure = false;
                }
            } else if (rcvd_wot == SIO) {
                if (iinfoi->session_index >= MAX_CONNECTION_PER_SIO_WORKER) { CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol); return FAILURE; }
                master_sio_c_session_t *sio_session = &master_ctx->sio_c_session[(rcvd_index * MAX_CONNECTION_PER_SIO_WORKER) + iinfoi->session_index];
                if (sio_session->in_use) {
                    for (uint16_t i = 0; i < MAX_MASTER_COW_SESSIONS; ++i) {
                        master_cow_c_session_t *cow_session = &master_ctx->cow_c_session[i];
                        if (cow_session->in_use && cow_session->id_connection == sio_session->id_connection &&
                            sockaddr_equal((const struct sockaddr *)&cow_session->remote_addr, (const struct sockaddr *)&sio_session->remote_addr)) {
                            uint8_t logic_index = select_best_worker(label, master_ctx, LOGIC);
                            if (logic_index < MAX_LOGIC_WORKERS) {
                                const ipc_master_logic_idconn_t idconn = { .operation_type = IOP_DELETE, .connection_type = CDCN_AB_TIMESYNC, .id_connection = cow_session->id_connection, .remote_addr = cow_session->remote_addr, .src_wot = COW, .src_index = cow_session->cow_index, .src_session_index = (uint8_t)(i % MAX_CONNECTION_PER_COW_WORKER) };
                                if (master_logic_idconn(label, master_ctx, logic_index, &idconn) != SUCCESS) LOG_ERROR("%sFailed to notify LOGIC %u about ended Id Connection %llu.", label, (unsigned)logic_index, (unsigned long long)cow_session->id_connection);
                            }
                            cow_session->cow_index = 0xff; cow_session->logic_index = 0xff; cow_session->in_use = false; cow_session->in_secure = false; break;
                        }
                    }
                    sio_session->sio_index = 0xff; sio_session->in_use = false; sio_session->in_secure = false;
                }
            } else { CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol); return FAILURE; }
            break;
        }
        case IT_WAKEUP: {
            LOG_INFO("%sIT_WAKEUP received...", label);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
            break;
        }
        default:
			LOG_ERROR("%sUnknown info flag %d. Ignoring.", label, iinfoi->flag);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
            return FAILURE;
    }
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}

status_t handle_master_ipc_info_jabatan(const char *label, master_context_t *master_ctx, worker_type_t rcvd_wot, uint8_t rcvd_index, worker_security_t *security, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(label, &master_ctx->oritlsf_pool,
                                                                  security->aes_key, security->remote_nonce, &security->remote_ctr,
                                                                  (uint8_t*)ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
                                                                  );
    if (deserialized_ircvdi.status != SUCCESS) {
        LOG_ERROR("%sipc_deserialize gagal dengan status %d.", label, deserialized_ircvdi.status);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return deserialized_ircvdi.status;
    } else {
        LOG_DEBUG("%sipc_deserialize BERHASIL.", label);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    }
    ipc_protocol_t* received_protocol = deserialized_ircvdi.r_ipc_protocol_t;
    ipc_worker_master_info_jabatan_t *iinfoij = received_protocol->payload.ipc_worker_master_info_jabatan;
    switch (iinfoij->jabatan) {
        case NOBODY: {
                         master_ctx->jabatan = NOBODY;
                         master_ctx->listen_port = 0;
                         LOG_INFO("%sJabatan NOBODY received from %s %d session %d.", label, get_worker_name(rcvd_wot), rcvd_index, iinfoij->session_index);
                         break;
                     }
        case IRJEN: {
                        master_ctx->jabatan = IRJEN;
                        master_ctx->listen_port = 0;
                        LOG_INFO("%sJabatan IRJEN received from %s %d session %d.", label, get_worker_name(rcvd_wot), rcvd_index, iinfoij->session_index);
                        break;
                    }
        case PRESIDEN: {
                           master_ctx->jabatan = PRESIDEN;
                           master_ctx->listen_port = 0;
                           LOG_INFO("%sJabatan PRESIDEN received from %s %d session %d.", label, get_worker_name(rcvd_wot), rcvd_index, iinfoij->session_index);
                           break;
                       }
        case AB: {
                     master_ctx->jabatan = AB;
                     master_ctx->listen_port = ORILINK_AB_PORT;
                     LOG_INFO("%sJabatan AB received from %s %d session %d.", label, get_worker_name(rcvd_wot), rcvd_index, iinfoij->session_index);
                     break;
                 }
        default: {
                     LOG_ERROR("%sUnknown Jabatan %d. Ignoring.", label, iinfoij->jabatan);
                     CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                     return FAILURE;
                 }
    }
    async_delete_event(label, &master_ctx->master_async, &master_ctx->ipv4_udp, EIT_FD);
    CLOSE_FD(&master_ctx->ipv4_udp);
    async_delete_event(label, &master_ctx->master_async, &master_ctx->ipv6_udp, EIT_FD);
    CLOSE_FD(&master_ctx->ipv6_udp);
    if (setup_master_socket_udp(label, master_ctx) != SUCCESS) {
        LOG_ERROR("%sFailed to setup_master_socket_udp. Initiating graceful shutdown...", label);
        master_ctx->shutdown_requested = 1;
        master_workers_info(label, master_ctx, IT_SHUTDOWN);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    if (async_create_in_event(label, &master_ctx->master_async, &master_ctx->ipv4_udp) != SUCCESS) {
        LOG_ERROR("%sFailed to async_create_inout_event socket_udp. Initiating graceful shutdown...", label);
        master_ctx->shutdown_requested = 1;
        master_workers_info(label, master_ctx, IT_SHUTDOWN);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    if (async_create_in_event(label, &master_ctx->master_async, &master_ctx->ipv6_udp) != SUCCESS) {
        LOG_ERROR("%sFailed to async_create_inout_event socket_udp. Initiating graceful shutdown...", label);
        master_ctx->shutdown_requested = 1;
        master_workers_info(label, master_ctx, IT_SHUTDOWN);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    LOG_INFO("%sPID %d UDP Server listening on port %d.", label, master_ctx->master_pid, master_ctx->listen_port);
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}

status_t handle_worker_ipc_info(const char *label, master_context_t *master_ctx, worker_type_t rcvd_wot, uint8_t rcvd_index, worker_security_t *security, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(label, &master_ctx->oritlsf_pool,
                                                                  security->aes_key, security->remote_nonce, &security->remote_ctr,
                                                                  (uint8_t*)ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
                                                                  );
    if (deserialized_ircvdi.status != SUCCESS) {
        LOG_ERROR("%sipc_deserialize gagal dengan status %d.", label, deserialized_ircvdi.status);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return deserialized_ircvdi.status;
    } else {
        LOG_DEBUG("%sipc_deserialize BERHASIL.", label);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    }
    ipc_protocol_t* received_protocol = deserialized_ircvdi.r_ipc_protocol_t;
    ipc_worker_worker_info_t *iinfoi = received_protocol->payload.ipc_worker_worker_info;
    switch (iinfoi->flag) {
		case IT_READNKEYS:
        case IT_NKEYSEMPTY:
        case IT_APPNDNKEYS:
        case IT_APPNDNKEYS_SUCCESS:
        case IT_APPNDNKEYS_FAILURE:
        case IT_READERA:
        case IT_ERAEMPTY:
        case IT_APPNDERA:
		case IT_APPNDERA_SUCCESS:
		case IT_APPNDERA_FAILURE: {
            if (calculate_avgtt(label, master_ctx, rcvd_wot, rcvd_index) != SUCCESS) {
                CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                return FAILURE;
            }
            uint8_t worker_index = 0xff;
            if (iinfoi->dst_index == 0xff) {
				worker_index = select_best_worker(label, master_ctx, iinfoi->dst_wot);
			} else {
				worker_index = iinfoi->dst_index;
			}
			const char *worker_name = get_worker_name(iinfoi->dst_wot);
			if (worker_index == 0xff) {
				LOG_ERROR("%sFailed to select an %s worker for new task. Initiating graceful shutdown...", label, worker_name);
				master_ctx->shutdown_requested = 1;
				master_workers_info(label, master_ctx, IT_SHUTDOWN);
				CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                return FAILURE;
			}
			if (new_task_metrics(label, master_ctx, iinfoi->dst_wot, worker_index) != SUCCESS) {
				LOG_ERROR("%sFailed to input new task in %s %d metrics. Initiating graceful shutdown...", label, worker_name, worker_index);
				master_ctx->shutdown_requested = 1;
				master_workers_info(label, master_ctx, IT_SHUTDOWN);
				CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                return FAILURE;
			}
			if (relay_worker_master_worker_info(
				label,
				master_ctx,
				iinfoi->dst_wot,
				worker_index,
				iinfoi->src_wot,
				iinfoi->src_index,
				iinfoi->flag
			) != SUCCESS
			)
			{
				LOG_ERROR("%sFailed to infoing %d to %s %d. Initiating graceful shutdown...", label, iinfoi->flag, worker_name, worker_index);
				master_ctx->shutdown_requested = 1;
				master_workers_info(label, master_ctx, IT_SHUTDOWN);
				return FAILURE;
			}
            break;
        }
        default:
			LOG_ERROR("%sUnknown info flag %d. Ignoring.", label, iinfoi->flag);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
            return FAILURE;
    }
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}

status_t handle_worker_ipc_info_jabatan(const char *label, master_context_t *master_ctx, worker_type_t rcvd_wot, uint8_t rcvd_index, worker_security_t *security, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(label, &master_ctx->oritlsf_pool,
                                                                  security->aes_key, security->remote_nonce, &security->remote_ctr,
                                                                  (uint8_t*)ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
                                                                  );
    if (deserialized_ircvdi.status != SUCCESS) {
        LOG_ERROR("%sipc_deserialize gagal dengan status %d.", label, deserialized_ircvdi.status);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return deserialized_ircvdi.status;
    } else {
        LOG_DEBUG("%sipc_deserialize BERHASIL.", label);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    }
    ipc_protocol_t* received_protocol = deserialized_ircvdi.r_ipc_protocol_t;
    ipc_worker_worker_info_jabatan_t *iinfoij = received_protocol->payload.ipc_worker_worker_info_jabatan;
    // Tugas logic pengirim belum selesai pada info jabatan ini dan pengirim harus menjadi inisiator task pertama,
    // jadi calculate_avgtt pengirim baru dihitung setelah protocol JABATAN_JOBDESK
    // saat task berikutnya diserahkan ke logic lain.
    //if (calculate_avgtt(label, master_ctx, rcvd_wot, rcvd_index) != SUCCESS) {
    //    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
    //    return FAILURE;
    //}
    uint8_t worker_index = 0xff;
    if (iinfoij->dst_index == 0xff) {
        worker_index = select_best_worker(label, master_ctx, iinfoij->dst_wot);
    } else {
        worker_index = iinfoij->dst_index;
    }
    const char *worker_name = get_worker_name(iinfoij->dst_wot);
    if (worker_index == 0xff) {
        LOG_ERROR("%sFailed to select an %s worker for new task. Initiating graceful shutdown...", label, worker_name);
        master_ctx->shutdown_requested = 1;
        master_workers_info(label, master_ctx, IT_SHUTDOWN);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    // Info jabatan ini hanya info dan tidak ada laporan balik dari worker penerimanya,
    // jadi new_task_metrics untuk worker tujuan tidak diperlukan di sini.
    //if (new_task_metrics(label, master_ctx, iinfoij->dst_wot, worker_index) != SUCCESS) {
    //    LOG_ERROR("%sFailed to input new task in %s %d metrics. Initiating graceful shutdown...", label, worker_name, worker_index);
    //    master_ctx->shutdown_requested = 1;
    //    master_workers_info(label, master_ctx, IT_SHUTDOWN);
    //    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
    //    return FAILURE;
    //}
    if (relay_worker_master_worker_info_jabatan(
        label,
        master_ctx,
        iinfoij->dst_wot,
        worker_index,
        iinfoij->src_wot,
        iinfoij->src_index,
        iinfoij->jabatan
    ) != SUCCESS
    )
    {
        LOG_ERROR("%sFailed to relaying jabatan info to %s %d. Initiating graceful shutdown...", label, worker_name, worker_index);
        master_ctx->shutdown_requested = 1;
        master_workers_info(label, master_ctx, IT_SHUTDOWN);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}

status_t handle_worker_ipc_jabatan_jobdesk(const char *label, master_context_t *master_ctx, worker_type_t rcvd_wot, uint8_t rcvd_index, worker_security_t *security, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(label, &master_ctx->oritlsf_pool,
                                                                  security->aes_key, security->remote_nonce, &security->remote_ctr,
                                                                  (uint8_t*)ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
                                                                  );
    if (deserialized_ircvdi.status != SUCCESS) {
        LOG_ERROR("%sipc_deserialize gagal dengan status %d.", label, deserialized_ircvdi.status);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return deserialized_ircvdi.status;
    } else {
        LOG_DEBUG("%sipc_deserialize BERHASIL.", label);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    }
    ipc_protocol_t* received_protocol = deserialized_ircvdi.r_ipc_protocol_t;
    ipc_jabatan_jobdesk_t *idatai = received_protocol->payload.ipc_jabatan_jobdesk;
    if (calculate_avgtt(label, master_ctx, rcvd_wot, rcvd_index) != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    uint8_t worker_index = 0xff;
    if (idatai->dst_index == 0xff) {
        worker_index = select_best_worker(label, master_ctx, idatai->dst_wot);
    } else {
        worker_index = idatai->dst_index;
    }
    const char *worker_name = get_worker_name(idatai->dst_wot);
    if (worker_index == 0xff) {
        LOG_ERROR("%sFailed to select an %s worker for new task. Initiating graceful shutdown...", label, worker_name);
        master_ctx->shutdown_requested = 1;
        master_workers_info(label, master_ctx, IT_SHUTDOWN);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    if (new_task_metrics(label, master_ctx, idatai->dst_wot, worker_index) != SUCCESS) {
        LOG_ERROR("%sFailed to input new task in %s %d metrics. Initiating graceful shutdown...", label, worker_name, worker_index);
        master_ctx->shutdown_requested = 1;
        master_workers_info(label, master_ctx, IT_SHUTDOWN);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    if (relay_worker_master_jabatan_jobdesk(
        label,
        master_ctx,
        idatai->dst_wot,
        worker_index,
        idatai->src_wot,
        idatai->src_index,
        idatai->src_session_index,
        idatai->dst_session_index,
        idatai->last_task_finished
    ) != SUCCESS
    )
    {
        LOG_ERROR("%sFailed to relaying logic task to %s %d. Initiating graceful shutdown...", label, worker_name, worker_index);
        master_ctx->shutdown_requested = 1;
        master_workers_info(label, master_ctx, IT_SHUTDOWN);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}

status_t handle_worker_ipc_logic_logic_timesync(const char *label, master_context_t *master_ctx, worker_type_t rcvd_wot, uint8_t rcvd_index, worker_security_t *security, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(label, &master_ctx->oritlsf_pool,
                                                                  security->aes_key, security->remote_nonce, &security->remote_ctr,
                                                                  (uint8_t*)ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
                                                                  );
    if (deserialized_ircvdi.status != SUCCESS) {
        LOG_ERROR("%sipc_deserialize gagal dengan status %d.", label, deserialized_ircvdi.status);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
        return deserialized_ircvdi.status;
    } else {
        LOG_DEBUG("%sipc_deserialize BERHASIL.", label);
        CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    }
    ipc_protocol_t* received_protocol = deserialized_ircvdi.r_ipc_protocol_t;
    ipc_logic_logic_timesync_t *idatai = received_protocol->payload.ipc_logic_logic_timesync;
    uint8_t worker_index = 0xff;
    if (idatai->dst_index == 0xff) {
        worker_index = select_best_worker(label, master_ctx, idatai->dst_wot);
    } else {
        worker_index = idatai->dst_index;
    }
    const char *worker_name = get_worker_name(idatai->dst_wot);
    if (worker_index == 0xff) {
        LOG_ERROR("%sFailed to select an %s worker for new task. Initiating graceful shutdown...", label, worker_name);
        master_ctx->shutdown_requested = 1;
        master_workers_info(label, master_ctx, IT_SHUTDOWN);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    if (relay_worker_master_logic_logic_timesync(
        label,
        master_ctx,
        idatai->dst_wot,
        worker_index,
        idatai->src_wot,
        idatai->src_index,
        idatai->src_session_index,
        idatai->dst_session_index,
        idatai->first_start,
        idatai->next_timesync_deadline
    ) != SUCCESS
    )
    {
        LOG_ERROR("%sFailed to relaying logic logic timesync to %s %d. Initiating graceful shutdown...", label, worker_name, worker_index);
        master_ctx->shutdown_requested = 1;
        master_workers_info(label, master_ctx, IT_SHUTDOWN);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}

status_t handle_master_ipc_logic_master_timesync(const char *label, master_context_t *master_ctx, worker_type_t rcvd_wot, uint8_t rcvd_index, worker_security_t *security, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized = ipc_deserialize(label, &master_ctx->oritlsf_pool,
            security->aes_key, security->remote_nonce, &security->remote_ctr,
            ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n);
    CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    if (deserialized.status != SUCCESS) {
        LOG_ERROR("%sFailed to deserialize IPC_LOGIC_MASTER_TIMESYNC.", label);
        return deserialized.status;
    }
    ipc_protocol_t *received = deserialized.r_ipc_protocol_t;
    const ipc_logic_master_timesync_t *update = received->payload.ipc_logic_master_timesync;
    if (rcvd_wot != LOGIC || rcvd_index >= MAX_LOGIC_WORKERS || update->session_index != 0xff) {
        LOG_ERROR("%sInvalid LOGIC MASTER TIMESYNC route.", label);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received);
        return FAILURE_IPYLD;
    }
    master_ctx->first_start = update->first_start;
    master_ctx->next_timesync_deadline = update->next_timesync_deadline;
    LOG_INFO("%sTIMESYNC snapshot received from LOGIC %u: first_start %u next_timesync_deadline %llu.",
            label, (unsigned)rcvd_index, (unsigned)update->first_start,
            (unsigned long long)update->next_timesync_deadline);
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received);
    return SUCCESS;
}

status_t handle_master_ipc_worker_master_disconnect(const char *label, master_context_t *master_ctx, worker_type_t rcvd_wot, uint8_t rcvd_index, worker_security_t *security, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized = ipc_deserialize(label, &master_ctx->oritlsf_pool,
            security->aes_key, security->remote_nonce, &security->remote_ctr,
            ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n);
    CLOSE_IPC_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &ircvdi->r_ipc_raw_protocol_t);
    if (deserialized.status != SUCCESS) {
        LOG_ERROR("%sFailed to deserialize IPC_WORKER_MASTER_DISCONNECT.", label);
        return deserialized.status;
    }
    ipc_protocol_t *received = deserialized.r_ipc_protocol_t;
    const ipc_worker_master_disconnect_t *update = received->payload.ipc_worker_master_disconnect;
    if (!update) {
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received);
        return FAILURE_IPYLD;
    }
    if (calculate_avgtt(label, master_ctx, rcvd_wot, rcvd_index) != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received);
        return FAILURE;
    }
    if (rcvd_wot == COW && update->session_index < MAX_CONNECTION_PER_COW_WORKER) {
        master_cow_c_session_t *cow_session = &master_ctx->cow_c_session[(rcvd_index * MAX_CONNECTION_PER_COW_WORKER) + update->session_index];
        if (cow_session->in_use) {
            orilink_ab_queue_t *entry = orilink_find_ab_queue(master_ctx->orilink_ab_queue_head, &cow_session->remote_addr);
            if (entry) {
                calculate_oricle_double(label, &master_ctx->oritlsf_pool, "[RETRY AB]", entry->retry,
                        (double)update->try_count, ((double)MAX_RETRY_CNT * (double)2));
                if (update->rtt > 0.0 && update->rtt < 1e300) {
                    calculate_oricle_double(label, &master_ctx->oritlsf_pool, "[RTT AB]", entry->rtt,
                            update->rtt, ((double)MAX_RTT_SEC * (double)1e9 * (double)2));
                }
            }
            for (uint16_t i = 0; i < MAX_MASTER_SIO_SESSIONS; ++i) {
                master_sio_c_session_t *sio_session = &master_ctx->sio_c_session[i];
                if (sio_session->in_use && sio_session->id_connection == cow_session->id_connection &&
                    sockaddr_equal((const struct sockaddr *)&sio_session->remote_addr, (const struct sockaddr *)&cow_session->remote_addr)) {
                    sio_session->sio_index = 0xff; sio_session->in_use = false; sio_session->in_secure = false; break;
                }
            }
            uint8_t logic_index = select_best_worker(label, master_ctx, LOGIC);
            if (logic_index < MAX_LOGIC_WORKERS) {
                const ipc_master_logic_idconn_t idconn = { .operation_type = IOP_DELETE, .connection_type = CDCN_AB_TIMESYNC, .id_connection = cow_session->id_connection, .remote_addr = cow_session->remote_addr, .src_wot = COW, .src_index = rcvd_index, .src_session_index = update->session_index };
                if (master_logic_idconn(label, master_ctx, logic_index, &idconn) != SUCCESS) {
                    LOG_ERROR("%sFailed to notify LOGIC %u about ended Id Connection %llu.", label, (unsigned)logic_index, (unsigned long long)cow_session->id_connection);
                }
            }
            cow_session->cow_index = 0xff; cow_session->logic_index = 0xff; cow_session->in_use = false; cow_session->in_secure = false;
        }
    } else if (rcvd_wot == SIO && update->session_index < MAX_CONNECTION_PER_SIO_WORKER) {
        master_sio_c_session_t *sio_session = &master_ctx->sio_c_session[(rcvd_index * MAX_CONNECTION_PER_SIO_WORKER) + update->session_index];
        if (sio_session->in_use) {
            for (uint16_t i = 0; i < MAX_MASTER_COW_SESSIONS; ++i) {
                master_cow_c_session_t *cow_session = &master_ctx->cow_c_session[i];
                if (cow_session->in_use && cow_session->id_connection == sio_session->id_connection &&
                    sockaddr_equal((const struct sockaddr *)&cow_session->remote_addr, (const struct sockaddr *)&sio_session->remote_addr)) {
                    orilink_ab_queue_t *entry = orilink_find_ab_queue(master_ctx->orilink_ab_queue_head, &cow_session->remote_addr);
                    if (entry) {
                        calculate_oricle_double(label, &master_ctx->oritlsf_pool, "[RETRY AB]", entry->retry,
                                (double)update->try_count, ((double)MAX_RETRY_CNT * (double)2));
                        if (update->rtt > 0.0 && update->rtt < 1e300) {
                            calculate_oricle_double(label, &master_ctx->oritlsf_pool, "[RTT AB]", entry->rtt,
                                    update->rtt, ((double)MAX_RTT_SEC * (double)1e9 * (double)2));
                        }
                    }
                    uint8_t logic_index = select_best_worker(label, master_ctx, LOGIC);
                    if (logic_index < MAX_LOGIC_WORKERS) {
                        const ipc_master_logic_idconn_t idconn = { .operation_type = IOP_DELETE, .connection_type = CDCN_AB_TIMESYNC, .id_connection = cow_session->id_connection, .remote_addr = cow_session->remote_addr, .src_wot = COW, .src_index = cow_session->cow_index, .src_session_index = (uint8_t)(i % MAX_CONNECTION_PER_COW_WORKER) };
                        if (master_logic_idconn(label, master_ctx, logic_index, &idconn) != SUCCESS) {
                            LOG_ERROR("%sFailed to notify LOGIC %u about ended Id Connection %llu.", label, (unsigned)logic_index, (unsigned long long)cow_session->id_connection);
                        }
                    }
                    cow_session->cow_index = 0xff; cow_session->logic_index = 0xff; cow_session->in_use = false; cow_session->in_secure = false;
                    break;
                }
            }
            sio_session->sio_index = 0xff; sio_session->in_use = false; sio_session->in_secure = false;
        }
    } else {
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received);
        return FAILURE_IPYLD;
    }
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received);
    return SUCCESS;
}
