#include "orilink/ab_queue.h"

void cleanup_master(const char *label, master_context_t *master_ctx) {
    for (uint8_t ixxxx=0;ixxxx<MAX_SIO_WORKERS;++ixxxx) {
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->sio_session[ixxxx].rekeying);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->sio_session[ixxxx].healthy);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->sio_session[ixxxx].upp);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->sio_session[ixxxx].security);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->sio_session[ixxxx].metrics);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->sio_session[ixxxx].avgtt);
        CLOSE_ET_BUFFER(&master_ctx->oritlsf_pool, &master_ctx->sio_session[ixxxx].buffer);
    }
    for (uint8_t ixxxx=0;ixxxx<MAX_LOGIC_WORKERS;++ixxxx) {
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->logic_session[ixxxx].rekeying);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->logic_session[ixxxx].healthy);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->logic_session[ixxxx].upp);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->logic_session[ixxxx].security);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->logic_session[ixxxx].metrics);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->logic_session[ixxxx].avgtt);
        CLOSE_ET_BUFFER(&master_ctx->oritlsf_pool, &master_ctx->logic_session[ixxxx].buffer);
    }
    for (uint8_t ixxxx=0;ixxxx<MAX_COW_WORKERS;++ixxxx) {
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->cow_session[ixxxx].rekeying);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->cow_session[ixxxx].healthy);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->cow_session[ixxxx].upp);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->cow_session[ixxxx].security);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->cow_session[ixxxx].metrics);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->cow_session[ixxxx].avgtt);
        CLOSE_ET_BUFFER(&master_ctx->oritlsf_pool, &master_ctx->cow_session[ixxxx].buffer);
    }
    for (uint8_t ixxxx=0;ixxxx<MAX_DBR_WORKERS;++ixxxx) {
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->dbr_session[ixxxx].rekeying);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->dbr_session[ixxxx].healthy);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->dbr_session[ixxxx].upp);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->dbr_session[ixxxx].security);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->dbr_session[ixxxx].metrics);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->dbr_session[ixxxx].avgtt);
        CLOSE_ET_BUFFER(&master_ctx->oritlsf_pool, &master_ctx->dbr_session[ixxxx].buffer);
    }
    for (uint8_t ixxxx=0;ixxxx<MAX_DBW_WORKERS;++ixxxx) {
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->dbw_session[ixxxx].rekeying);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->dbw_session[ixxxx].healthy);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->dbw_session[ixxxx].upp);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->dbw_session[ixxxx].security);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->dbw_session[ixxxx].metrics);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->dbw_session[ixxxx].avgtt);
        CLOSE_ET_BUFFER(&master_ctx->oritlsf_pool, &master_ctx->dbw_session[ixxxx].buffer);
    }
    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->sio_session);
    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->logic_session);
    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->cow_session);
    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->dbr_session);
    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->dbw_session);
    for (uint8_t sio_worker_idx=0;sio_worker_idx<MAX_SIO_WORKERS; ++sio_worker_idx) {
        for(uint8_t i = 0; i < MAX_CONNECTION_PER_SIO_WORKER; ++i) {
            master_ctx->sio_c_session[(sio_worker_idx * MAX_CONNECTION_PER_SIO_WORKER) + i].in_use = false;
            master_ctx->sio_c_session[(sio_worker_idx * MAX_CONNECTION_PER_SIO_WORKER) + i].sio_index = 0xff;
            memset(&master_ctx->sio_c_session[(sio_worker_idx * MAX_CONNECTION_PER_SIO_WORKER) + i].remote_addr, 0, sizeof(struct sockaddr_in6));
            master_ctx->sio_c_session[(sio_worker_idx * MAX_CONNECTION_PER_SIO_WORKER) + i].id_connection = 0xffffffffffffffff;
        }
    }
    for (uint8_t cow_worker_idx=0;cow_worker_idx<MAX_COW_WORKERS; ++cow_worker_idx) {
        for(uint8_t i = 0; i < MAX_CONNECTION_PER_COW_WORKER; ++i) {
            master_ctx->cow_c_session[(cow_worker_idx * MAX_CONNECTION_PER_COW_WORKER) + i].in_use = false;
            master_ctx->cow_c_session[(cow_worker_idx * MAX_CONNECTION_PER_COW_WORKER) + i].cow_index = 0xff;
            master_ctx->cow_c_session[(cow_worker_idx * MAX_CONNECTION_PER_COW_WORKER) + i].logic_index = 0xff;
            master_ctx->cow_c_session[(cow_worker_idx * MAX_CONNECTION_PER_COW_WORKER) + i].connection_type = CCN_UNKNOWN;
            memset(&master_ctx->cow_c_session[(cow_worker_idx * MAX_CONNECTION_PER_COW_WORKER) + i].remote_addr, 0, sizeof(struct sockaddr_in6));
            master_ctx->cow_c_session[(cow_worker_idx * MAX_CONNECTION_PER_COW_WORKER) + i].id_connection = 0xffffffffffffffff;
        }
    }
    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->sio_c_session);
    oritlsf_free(&master_ctx->oritlsf_pool, (void **)&master_ctx->cow_c_session);
    orilink_cleanup_ab_queue(&master_ctx->oritlsf_pool, &master_ctx->orilink_ab_queue_head, &master_ctx->orilink_ab_queue_tail);
    master_disconnect_ack_cleanup(master_ctx);
    master_ctx->shutdown_requested = 0;
    master_ctx->hb_check_times = (uint16_t)0;
    master_ctx->is_rekeying = false;
    master_ctx->all_workers_is_ready = false;
    master_ctx->last_sio_rr_idx = 0;
    master_ctx->last_logic_rr_idx = 0;
    master_ctx->last_cow_rr_idx = 0;
    master_ctx->last_dbr_rr_idx = 0;
    master_ctx->last_dbw_rr_idx = 0;
    async_delete_event(label, &master_ctx->master_async, &master_ctx->ipv4_udp, EIT_FD);
    CLOSE_FD(&master_ctx->ipv4_udp);
    async_delete_event(label, &master_ctx->master_async, &master_ctx->ipv6_udp, EIT_FD);
    CLOSE_FD(&master_ctx->ipv6_udp);
    async_delete_event(label, &master_ctx->master_async, &master_ctx->shutdown_event_fd->event_id, master_ctx->shutdown_event_fd->event_type);
    CLOSE_EVENT_ID(&master_ctx->oritlsf_pool, &master_ctx->shutdown_event_fd);
    //----------------------------------------------------------------------
    async_timer_close(label, &master_ctx->master_async, &master_ctx->check_healthy_timer);
    //----------------------------------------------------------------------
    CLOSE_FD(&master_ctx->master_async.async_fd);
    master_ctx->listen_port = (uint16_t)0;
    //----------------------------------------------------------------------
    void *reclaimed_buffer = oritlsf_cleanup_pool(label, &master_ctx->oritlsf_pool);
    if (reclaimed_buffer != master_ctx->arena_buffer) {
        LOG_ERROR("%sFailed To oritlsf_cleanup_pool.", label);
    }
    free(master_ctx->arena_buffer);
    database_close(g_database_env, g_database_pkhash);
    database_close(g_database_env, g_database_era);
    database_deinit_env(label, &g_database_env);
    database_close(g_dataab_env, g_dataab_metrics);
    database_deinit_env(label, &g_dataab_env);
    database_close(g_nodekeys_env, g_nodekeys_keys);
    database_deinit_env(label, &g_nodekeys_env);
}
