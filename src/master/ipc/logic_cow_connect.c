#include "ipc.h"
#include "master/master.h"
#include "master/worker_ipc_cmds.h"

static status_t relay_logic_cow_connect(const char *label, master_context_t *master_ctx,
        const ipc_logic_cow_connect_t *request)
{
    uint8_t index = request->dst_index;
    master_worker_session_t *worker = get_master_worker_session(master_ctx, COW, index);
    if (!worker || !worker->upp || worker->upp->uds[0] == -1 ||
        !worker->rekeying || !worker->security || !worker->buffer) return FAILURE;

    ipc_protocol_t_status_t cmd = ipc_prepare_cmd_logic_cow_connect(
            label, &master_ctx->oritlsf_pool, COW, index, request);
    if (cmd.status != SUCCESS) return cmd.status;

    int *worker_uds_fd = &worker->upp->uds[0];
    if (worker->rekeying->is_rekeying) {
        status_t queued = ipc_add_tail_protocol_queue(label, &master_ctx->oritlsf_pool, COW, index,
                worker_uds_fd, worker->buffer, cmd.r_ipc_protocol_t,
                &worker->rekeying->rekeying_queue_head, &worker->rekeying->rekeying_queue_tail);
        if (queued != SUCCESS) CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd.r_ipc_protocol_t);
        return queued;
    }
    worker_security_t *security = worker->security;
    ssize_t_status_t sent = send_ipc_protocol_message(label, &master_ctx->oritlsf_pool,
            security->aes_key, security->mac_key, security->local_nonce, &security->local_ctr,
            worker_uds_fd, worker->buffer, cmd.r_ipc_protocol_t);
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &cmd.r_ipc_protocol_t);
    return sent.status;
}

status_t handle_worker_ipc_logic_cow_connect(const char *label, master_context_t *master_ctx, worker_type_t rcvd_wot, uint8_t rcvd_index, worker_security_t *security, ipc_raw_protocol_t_status_t *ircvdi) {
    ipc_protocol_t_status_t deserialized_ircvdi = ipc_deserialize(label, &master_ctx->oritlsf_pool,
                                                                  security->aes_key, security->remote_nonce, &security->remote_ctr,
                                                                  ircvdi->r_ipc_raw_protocol_t->recv_buffer, ircvdi->r_ipc_raw_protocol_t->n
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
    ipc_logic_cow_connect_t request = *received_protocol->payload.ipc_logic_cow_connect;
    if (calculate_avgtt(label, master_ctx, rcvd_wot, rcvd_index) != SUCCESS) {
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE;
    }
    //----------------------------------------------------------------------
    // Master mengisi indeks COW dan indeks sesi sebelum relay.
    //----------------------------------------------------------------------
    if (rcvd_wot != LOGIC || request.src_wot != LOGIC || request.src_index != rcvd_index ||
        request.src_session_index != 0xff || request.dst_wot != COW ||
        request.dst_index != 0xff || request.dst_session_index != 0xff ||
        request.session_index != 0xff || request.remote_addr.sin6_port == 0) {
        LOG_ERROR("%sInvalid LOGIC COW CONNECT request.", label);
        CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
        return FAILURE_IPYLD;
    }

    switch (request.connection_type) {
        case CDCN_AB_TIMESYNC: {
            if (request.id_connection == UINT64_MAX) {
                LOG_ERROR("%sInvalid LOGIC COW CONNECT request.", label);
                CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                return FAILURE_IPYLD;
            }
            uint16_t found = 0;
            for (; found < MAX_MASTER_COW_SESSIONS; ++found) {
                const master_cow_c_session_t *session = &master_ctx->cow_c_session[found];
                if (session->in_use && session->id_connection == request.id_connection &&
                    sockaddr_equal((const struct sockaddr *)&session->remote_addr,
                            (const struct sockaddr *)&request.remote_addr)) {
                    break;
                }
            }
            if (found == MAX_MASTER_COW_SESSIONS) {
                LOG_ERROR("%sCOW disconnect targets an unknown Id Connection %llu.", label,
                        (unsigned long long)request.id_connection);
                CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                return FAILURE_NOTFOUND;
            }
            request.dst_index = (uint8_t)(found / MAX_CONNECTION_PER_COW_WORKER);
            request.dst_session_index = (uint8_t)(found % MAX_CONNECTION_PER_COW_WORKER);
            request.session_index = request.dst_session_index;
            status_t status = relay_logic_cow_connect(label, master_ctx, &request);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
            return status;
        }
        case CCN_AB_TIMESYNC: {
            if (request.id_connection != UINT64_MAX) {
                LOG_ERROR("%sInvalid LOGIC COW CONNECT request.", label);
                CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                return FAILURE_IPYLD;
            }
            const struct sockaddr_in6 *remote_addr = &request.remote_addr;
            for (uint16_t existing_slot = 0; existing_slot < MAX_MASTER_COW_SESSIONS; ++existing_slot) {
                const master_cow_c_session_t *session = &master_ctx->cow_c_session[existing_slot];
                if (session->in_use && session->remote_addr.sin6_port == remote_addr->sin6_port &&
                    session->remote_addr.sin6_scope_id == remote_addr->sin6_scope_id &&
                    sockaddr_equal((const struct sockaddr *)&session->remote_addr,
                            (const struct sockaddr *)remote_addr)) {
                    LOG_DEBUG("%sCOW connection to this endpoint already assigned.", label);
                    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                    return SUCCESS;
                }
            }

            uint8_t cow_index = select_best_worker(label, master_ctx, COW);
            if (cow_index >= MAX_COW_WORKERS) {
                LOG_WARN("%sNo COW worker available for LOGIC COW CONNECT.", label);
                CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                return FAILURE_NOTFOUND;
            }
            master_cow_c_session_t *sessions = &master_ctx->cow_c_session[cow_index * MAX_CONNECTION_PER_COW_WORKER];
            uint8_t slot = 0;
            for (; slot < MAX_CONNECTION_PER_COW_WORKER; ++slot) {
                if (!sessions[slot].in_use) {
                    break;
                }
            }
            if (slot == MAX_CONNECTION_PER_COW_WORKER) {
                LOG_WARN("%sNo free COW %u slot for LOGIC COW CONNECT.", label, (unsigned)cow_index);
                CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                return FAILURE_NOTFOUND;
            }

            request.dst_index = cow_index;
            request.dst_session_index = slot;
            request.session_index = slot;
            status_t status = generate_uint64_t_id(label, &request.id_connection);
            if (status != SUCCESS) {
                CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                return status;
            }
            status = relay_logic_cow_connect(label, master_ctx, &request);
            if (status != SUCCESS) {
                LOG_ERROR("%sFailed to assign LOGIC COW CONNECT to COW %u. Initiating graceful shutdown...", label, (unsigned)cow_index);
                master_ctx->shutdown_requested = 1;
                master_workers_info(label, master_ctx, IT_SHUTDOWN);
                CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                return status;
            }
            sessions[slot] = (master_cow_c_session_t){
                .cow_index = cow_index,
                .logic_index = rcvd_index,
                .in_use = true,
                .connection_type = request.connection_type,
                .id_connection = request.id_connection,
                .remote_addr = request.remote_addr,
            };
            status = new_task_metrics(label, master_ctx, COW, cow_index);
            if (status != SUCCESS) {
                LOG_ERROR("%sFailed to input new task in COW %u metrics. Initiating graceful shutdown...", label, (unsigned)cow_index);
                master_ctx->shutdown_requested = 1;
                master_workers_info(label, master_ctx, IT_SHUTDOWN);
                CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
                return status;
            }
            break;
        }
        default: {
            LOG_ERROR("%sInvalid LOGIC COW CONNECT request.", label);
            CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
            return FAILURE_IPYLD;
        }
    }
    CLOSE_IPC_PROTOCOL(&master_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}
