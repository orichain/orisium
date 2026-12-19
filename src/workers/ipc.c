#include "ipc.h"
#include "orilink.h"
#include "orilink/hello1.h"
#include "types.h"
#include "workers/master_ipc_cmds.h"
#include "workers/worker_ipc_data.h"
#include "workers/worker_ipc_master_logic_idconn.h"
#include "workers/worker_ipc_master_logic_listab.h"
#include "workers/worker_ipc_master_logic_timesync.h"
#include "workers/worker_ipc_jabatan_jobdesk.h"
#include "workers/worker_ipc_logic_logic_timesync.h"
#include "workers/worker_ipc_logic_logic_listab.h"
#include "workers/worker_ipc_heartbeat.h"
#include "workers/worker_ipc_info.h"
#include "workers/workers.h"

/* Private handlers stay in this translation unit to share the existing salt generator state. */
#include "ipc/connect.inc"
#include "ipc/handshake.inc"

void handle_workers_ipc_closed_event(worker_context_t *worker_ctx) {
    LOG_INFO("%sMaster disconnected. Initiating graceful shutdown...", worker_ctx->label);
    worker_ctx->shutdown_requested = 1;
}

#include "orilink/retry.inc"
#include "orilink/hello4.inc"
#include "orilink/hello3.inc"
#include "orilink/hello2.inc"
#include "orilink/hello1.inc"
#include "orilink/hello4_ack.inc"
#include "orilink/disconnect.inc"
#include "orilink/disconnect_ack.inc"
#include "orilink/hello3_ack.inc"
#include "orilink/hello2_ack.inc"
#include "orilink/hello1_ack.inc"
#include "ipc/udp_data.inc"
#include "ipc/udp_data_ack.inc"

status_t handle_workers_ipc_event(worker_context_t *worker_ctx, void **worker_sessions, double *initial_delay_ms) {
    et_result_t retr;
    retr.failure = false;
    retr.partial = true;
    retr.event_type = EIT_FD;
    retr.status = FAILURE;
    do {
        retr = receive_ipc_raw_protocol_message(&worker_ctx->oritlsf_pool, worker_ctx->master_uds_fd, worker_ctx->buffer);
        if (worker_ctx->buffer->read_step == 1) {
            if (!retr.failure) {
                if (!retr.partial) {
                    ipc_raw_protocol_t_status_t ircvdi;
                    ircvdi.status = SUCCESS;
                    ircvdi.r_ipc_raw_protocol_t = (ipc_raw_protocol_t *)oritlsf_calloc(__FILE__, __LINE__, &worker_ctx->oritlsf_pool, 1, sizeof(ipc_raw_protocol_t));
                    ircvdi.r_ipc_raw_protocol_t->n = (uint32_t)worker_ctx->buffer->in_size_tb;
                    ircvdi.r_ipc_raw_protocol_t->recv_buffer = worker_ctx->buffer->buffer_in;
                    worker_ctx->buffer->buffer_in = NULL;
                    worker_ctx->buffer->read_step = 0;
                    worker_ctx->buffer->in_size_tb = 0;
                    worker_ctx->buffer->in_size_c = 0;
                    if (ipc_read_cleartext_header(worker_ctx->label, ircvdi.r_ipc_raw_protocol_t) != SUCCESS) {
                        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi.r_ipc_raw_protocol_t);
                        return FAILURE;
                    }
                    if (ipc_check_mac(
                        worker_ctx->label,
                        worker_ctx->mac_key,
                        ircvdi.r_ipc_raw_protocol_t
                    ) != SUCCESS
                    )
                    {
                        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi.r_ipc_raw_protocol_t);
                        return FAILURE;
                    }
                    if (ipc_read_header(
                        worker_ctx->label,
                        worker_ctx->mac_key,
                        worker_ctx->remote_nonce,
                        ircvdi.r_ipc_raw_protocol_t
                    ) != SUCCESS
                    )
                    {
                        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi.r_ipc_raw_protocol_t);
                        return FAILURE;
                    }
                    if (ipc_check_ctr(
                        worker_ctx->label,
                        worker_ctx->aes_key,
                        &worker_ctx->remote_ctr,
                        ircvdi.r_ipc_raw_protocol_t
                    ) != SUCCESS
                    )
                    {
                        CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi.r_ipc_raw_protocol_t);
                        return FAILURE;
                    }
                    switch (ircvdi.r_ipc_raw_protocol_t->type) {
                        case IPC_MASTER_WORKER_INFO: {
                            if (handle_master_workers_ipc_info(worker_ctx, &ircvdi) != SUCCESS) {
                                return FAILURE;
                            }
                            break;
                        }
                        case IPC_MASTER_LOGIC_IDCONN: {
                            if (handle_worker_master_logic_idconn(worker_ctx, &ircvdi) != SUCCESS) {
                                return FAILURE;
                            }
                            break;
                        }
                        case IPC_MASTER_LOGIC_LISTAB: {
                            if (handle_worker_master_logic_listab(worker_ctx, &ircvdi) != SUCCESS) {
                                return FAILURE;
                            }
                            break;
                        }
                        case IPC_MASTER_LOGIC_TIMESYNC: {
                            if (handle_worker_master_logic_timesync(worker_ctx, &ircvdi) != SUCCESS) {
                                return FAILURE;
                            }
                            break;
                        }
                        case IPC_MASTER_WORKER_INFO_JABATAN: {
                            if (handle_master_workers_ipc_info_jabatan(worker_ctx, &ircvdi) != SUCCESS) {
                                return FAILURE;
                            }
                            break;
                        }
                        case IPC_WORKER_WORKER_INFO: {
                            if (handle_worker_workers_ipc_info(worker_ctx, &ircvdi) != SUCCESS) {
                                return FAILURE;
                            }
                            break;
                        }
                        case IPC_WORKER_WORKER_DATA: {
                            if (handle_worker_workers_ipc_data(worker_ctx, &ircvdi) != SUCCESS) {
                                return FAILURE;
                            }
                            break;
                        }
                        case IPC_WORKER_WORKER_INFO_JABATAN: {
                            if (handle_worker_workers_ipc_info_jabatan(worker_ctx, &ircvdi) != SUCCESS) {
                                return FAILURE;
                            }
                            break;
                        }
                        case IPC_JABATAN_JOBDESK: {
                            if (handle_worker_workers_ipc_jabatan_jobdesk(worker_ctx, &ircvdi) != SUCCESS) {
                                return FAILURE;
                            }
                            break;
                        }
                        case IPC_LOGIC_LOGIC_TIMESYNC: {
                            if (handle_worker_workers_ipc_logic_logic_timesync(worker_ctx, &ircvdi) != SUCCESS) {
                                return FAILURE;
                            }
                            break;
                        }
                        case IPC_LOGIC_LOGIC_LISTAB: {
                            if (handle_worker_workers_ipc_logic_logic_listab(worker_ctx, &ircvdi) != SUCCESS) {
                                return FAILURE;
                            }
                            break;
                        }
                        case IPC_MASTER_WORKER_HELLO1_ACK: {
                            if (handle_workers_ipc_hello1_ack(worker_ctx, &ircvdi) != SUCCESS) {
                                return FAILURE;
                            }
                            break;
                        }
                        case IPC_MASTER_WORKER_HELLO2_ACK: {
                            if (handle_workers_ipc_hello2_ack(worker_ctx, *initial_delay_ms, &ircvdi) != SUCCESS) {
                                return FAILURE;
                            }
                            break;
                        }
                        case IPC_LOGIC_COW_SESSION: {
                            if (handle_workers_ipc_cow_connect(worker_ctx, worker_sessions, &ircvdi) != SUCCESS) {
                                return FAILURE;
                            }
                            break;
                        }
                        case IPC_UDP_DATA: {
                            if (handle_workers_ipc_udp_data(worker_ctx, worker_sessions, &ircvdi) != SUCCESS) {
                                return FAILURE;
                            }
                            break;
                        }
                        case IPC_UDP_DATA_ACK: {
                            if (handle_workers_ipc_udp_data_ack(worker_ctx, worker_sessions, &ircvdi) != SUCCESS) {
                                return FAILURE;
                            }
                            break;
                        }
                        default:
                            LOG_ERROR("%sUnknown IPC protocol type %d from Master. Ignoring.", worker_ctx->label, ircvdi.r_ipc_raw_protocol_t->type);
                            CLOSE_IPC_RAW_PROTOCOL(&worker_ctx->oritlsf_pool, &ircvdi.r_ipc_raw_protocol_t);
                    }
                }
            }
        }
        //======================================================================
        // !!!!!!Drain Sampe Kering!!!!!!
        //======================================================================
    } while (retr.status == SUCCESS && retr.event_type == EIT_FD);
    return SUCCESS;
}
