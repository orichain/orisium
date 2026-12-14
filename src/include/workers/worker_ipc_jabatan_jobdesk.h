#ifndef WORKERS_WORKER_IPC_JABATAN_JOBDESK_H
#define WORKERS_WORKER_IPC_JABATAN_JOBDESK_H

#include "ipc.h"
#include "types.h"
#include "workers/workers.h"

static inline status_t ab_timesync_sample(const char *label, int64_t *median_offset_ns) {
    const char *ntp_servers[] = {"pool.ntp.org", "time.google.com", "time.cloudflare.com"};
    int64_t ntp_offsets[3];
    uint8_t ntp_done = 0;
    if (!label || !median_offset_ns) {
        LOG_ERROR("%sInvalid input pointers.", label ? label : "[AB]: ");
        return FAILURE;
    }
    for (uint8_t i = 0; i < 3; i++) {
        int64_t offset_ns = 0;
        uint64_t rtt_ns = 0;
        if (ntp_query_offset(label, ntp_servers[i], 123, 1000, &offset_ns, &rtt_ns) == SUCCESS) {
            ntp_offsets[ntp_done++] = offset_ns;
        }
    }
    if (ntp_done == 0) return FAILURE;
    for (uint8_t i = 0; i < ntp_done; i++) {
        for (uint8_t j = i + 1; j < ntp_done; j++) {
            if (ntp_offsets[j] < ntp_offsets[i]) {
                int64_t tmp = ntp_offsets[i];
                ntp_offsets[i] = ntp_offsets[j];
                ntp_offsets[j] = tmp;
            }
        }
    }
    __int128 spread = (__int128)ntp_offsets[ntp_done - 1] - (__int128)ntp_offsets[0];
    if (spread > 1000000000) {
        LOG_ERROR("%sAB timesync sampel tersebar terlalu jauh: %lld ns.", label, (long long)spread);
        return FAILURE;
    }
    *median_offset_ns = ntp_offsets[ntp_done / 2];
    return SUCCESS;
}

static inline status_t handle_worker_workers_ipc_jabatan_jobdesk(worker_context_t *worker_ctx, ipc_raw_protocol_t_status_t *ircvdi) {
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
    ipc_jabatan_jobdesk_t *idatai = received_protocol->payload.ipc_jabatan_jobdesk;
    switch (*worker_ctx->wot) {
        case LOGIC: {
                        const char *jabatan_name = "NOBODY";
                        uint8_t tasksaatini = idatai->last_task_finished + 1;
                        switch (worker_ctx->jabatan) {
                            case IRJEN: {
											if (tasksaatini > MAX_IRJEN_JOBDESK) {
												tasksaatini = 1;
											}
                                            jabatan_name = "IRJEN";
                                            LOG_INFO("%sIRJEN jobdesk received from %s %d last_task_finished %u.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index, idatai->last_task_finished);
                                            break;
                                        }
                            case PRESIDEN: {
                                               if (tasksaatini > MAX_PRESIDEN_JOBDESK) {
													tasksaatini = 1;
											   }
                                               jabatan_name = "PRESIDEN";
                                               LOG_INFO("%sPRESIDEN jobdesk received from %s %d last_task_finished %u.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index, idatai->last_task_finished);
                                               break;
                                           }
                            case AB: {
										 if (tasksaatini > MAX_AB_JOBDESK) {
											tasksaatini = 1;
									     }
                                         jabatan_name = "AB";
                                         LOG_INFO("%sAB jobdesk received from %s %d last_task_finished %u.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index, idatai->last_task_finished);
                                         switch (tasksaatini) {
											 case 1: {
												 uint64_t_status_t now_rt = get_monotonic_time_ns(worker_ctx->label);
												 if (now_rt.status != SUCCESS) {
												     LOG_ERROR("%sWorker error. Initiating graceful shutdown...", worker_ctx->label);
												     worker_ctx->shutdown_requested = 1;
												     CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
												     return FAILURE;
												 }
												 if (worker_ctx->first_start) {
												     int64_t median_offset_ns = 0;
												     if (ab_timesync_sample(worker_ctx->label, &median_offset_ns) != SUCCESS) {
												         LOG_ERROR("%sAB Jobdesk 1 timesync gagal.", worker_ctx->label);
												         if (!worker_ctx->shutdown_requested) {
												             if (worker_master_jabatan_jobdesk(worker_ctx, LOGIC, 0xff, tasksaatini - 1) != SUCCESS) {
												                 LOG_ERROR("%sWorker error. Initiating graceful shutdown...", worker_ctx->label);
												                 worker_ctx->shutdown_requested = 1;
												                 CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
												                 return FAILURE;
												             }
												         }
												     } else {
												         worker_ctx->first_start = 0;
												         worker_ctx->next_timesync_deadline = now_rt.r_uint64_t + (5ULL * 60 * 1000 * 1000 * 1000);
												         LOG_INFO("%sAB Jobdesk 1 timesync selesai offset_ns %lld next_timesync_deadline %llu.", worker_ctx->label, (long long)median_offset_ns, (unsigned long long)worker_ctx->next_timesync_deadline);
												         for (uint8_t dst_index = 0; dst_index < MAX_LOGIC_WORKERS; dst_index++) {
												             if (dst_index != *worker_ctx->index && worker_master_logic_logic_timesync(worker_ctx, LOGIC, dst_index, worker_ctx->first_start, worker_ctx->next_timesync_deadline) != SUCCESS) {
												                 LOG_ERROR("%sWorker error. Initiating graceful shutdown...", worker_ctx->label);
												                 worker_ctx->shutdown_requested = 1;
												                 CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
												                 return FAILURE;
												             }
												         }
												     }
												 } else {
												     if (now_rt.r_uint64_t >= worker_ctx->next_timesync_deadline) {
												         int64_t median_offset_ns = 0;
												         if (ab_timesync_sample(worker_ctx->label, &median_offset_ns) != SUCCESS) {
												             LOG_ERROR("%sAB Jobdesk 1 timesync gagal.", worker_ctx->label);
												             if (!worker_ctx->shutdown_requested) {
												                 if (worker_master_jabatan_jobdesk(worker_ctx, LOGIC, 0xff, tasksaatini - 1) != SUCCESS) {
												                     LOG_ERROR("%sWorker error. Initiating graceful shutdown...", worker_ctx->label);
												                     worker_ctx->shutdown_requested = 1;
												                     CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
												                     return FAILURE;
												                 }
												             }
												         } else {
												             worker_ctx->next_timesync_deadline = now_rt.r_uint64_t + (5ULL * 60 * 1000 * 1000 * 1000);
												             LOG_INFO("%sAB Jobdesk 1 timesync selesai offset_ns %lld next_timesync_deadline %llu.", worker_ctx->label, (long long)median_offset_ns, (unsigned long long)worker_ctx->next_timesync_deadline);
												             for (uint8_t dst_index = 0; dst_index < MAX_LOGIC_WORKERS; dst_index++) {
												                 if (dst_index != *worker_ctx->index && worker_master_logic_logic_timesync(worker_ctx, LOGIC, dst_index, worker_ctx->first_start, worker_ctx->next_timesync_deadline) != SUCCESS) {
												                     LOG_ERROR("%sWorker error. Initiating graceful shutdown...", worker_ctx->label);
												                     worker_ctx->shutdown_requested = 1;
												                     CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
												                     return FAILURE;
												                 }
												             }
												         }
												     } else {
												         LOG_INFO("%sAB Jobdesk 1 belum deadline, akan menjalankan jobdesk %u.", worker_ctx->label, tasksaatini + 1);
												         tasksaatini++;
												         if (tasksaatini > MAX_AB_JOBDESK) {
												             tasksaatini = 1;
												         }
												     }
												 }
												 break;
											 }
											 default: {
												 LOG_INFO("%sAB jobdesk %u not defined yet.", worker_ctx->label, tasksaatini);
												 break;
											 }
										 }
                                         break;
                                     }
                            case NOBODY: {
											 if (tasksaatini > MAX_NOBODY_JOBDESK) {
												tasksaatini = 1;
											 }
                                             jabatan_name = "NOBODY";
                                             LOG_INFO("%sNOBODY jobdesk received from %s %d last_task_finished %u.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index, idatai->last_task_finished);
                                             break;
                                         }
                        }
                        LOG_INFO("%s%s Jobdesk %u selesai.", worker_ctx->label, jabatan_name, tasksaatini);
                        break;
                    }
        default: {
                     LOG_ERROR("%sUnknown Logic Task Receiver %s. Ignoring.", worker_ctx->label, get_worker_name(*worker_ctx->wot));
                     break;
                 }
    }
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}

#endif
