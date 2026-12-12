#ifndef WORKERS_COW_SESSION_H
#define WORKERS_COW_SESSION_H

#include "workers/control_packet.h"
#include "workers/metrics.h"

static inline status_t setup_cow_session(worker_context_t *ctx, cow_c_session_t *single_session, worker_type_t wot, uint8_t index, uint8_t session_index) {
    single_session->identity = (orilink_identity_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            1,
            sizeof(orilink_identity_t)
            );
    single_session->security = (orilink_security_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            1,
            sizeof(orilink_security_t)
            );
    single_session->metrics = (node_metrics_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            1,
            sizeof(node_metrics_t)
            );
    single_session->rtt = (oricle_double_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            1,
            sizeof(oricle_double_t)
            );
    single_session->retry = (oricle_double_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            1,
            sizeof(oricle_double_t)
            );
    single_session->healthy = (oricle_double_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            1,
            sizeof(oricle_double_t)
            );
    single_session->avgtt = (oricle_long_double_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            1,
            sizeof(oricle_long_double_t)
            );
    //----------------------------------------------------------------------
    initialize_node_metrics(ctx->label, single_session->metrics);
    //----------------------------------------------------------------------
    setup_control_packet(ctx->label, session_index, &single_session->hello1);
    setup_control_packet(ctx->label, session_index, &single_session->hello2);
    setup_control_packet(ctx->label, session_index, &single_session->hello3);
    setup_control_packet(ctx->label, session_index, &single_session->hello4);
    //----------------------------------------------------------------------
    setup_control_packet(ctx->label, session_index, &single_session->heartbeat.heartbeat);
    setup_control_packet_ack(&single_session->heartbeat.heartbeat_ack);
    single_session->heartbeat.heartbeat_interval = (double)0;
    single_session->heartbeat.last_send_heartbeat_interval = (double)0;
    single_session->heartbeat.heartbeat_cnt = 0x00;
    generate_si_id(ctx->label, session_index, &single_session->heartbeat.heartbeat_sender_timer_id.id);
    single_session->heartbeat.heartbeat_sender_timer_id.event = NULL;
    single_session->heartbeat.heartbeat_sender_timer_id.delay_us = 0.0;
    single_session->heartbeat.heartbeat_sender_timer_id.event_type = TE_GENERAL;
#if defined(ACCRCY_TEST)
    generate_si_id(ctx->label, session_index, &single_session->heartbeat.heartbeat_openner_timer_id.id);
    single_session->heartbeat.heartbeat_openner_timer_id.event = NULL;
    single_session->heartbeat.heartbeat_openner_timer_id.delay_us = 0.0;
    single_session->heartbeat.heartbeat_openner_timer_id.event_type = TE_GENERAL;
#endif
    //----------------------------------------------------------------------
    setup_oricle_double(single_session->retry, (double)0);
    setup_oricle_double(single_session->rtt, (double)0);
    setup_oricle_long_double(single_session->avgtt, (long double)0);
    setup_oricle_double(single_session->healthy, (double)100);
    orilink_identity_t *identity = single_session->identity;
    orilink_security_t *security = single_session->security;
    identity->id_connection = 0xffffffffffffffff;
    memset(&identity->remote_addr, 0, sizeof(struct sockaddr_in6));
    identity->remote_wot = UNKNOWN;
    identity->remote_index = 0xFF;
    identity->remote_session_index = 0xFF;
    identity->remote_id = 0xffffffffffffffff;
    identity->local_wot = wot;
    identity->local_index = index;
    identity->local_session_index = session_index;
    if (generate_uint64_t_id(ctx->label, &identity->local_id) != SUCCESS) return FAILURE;
    single_session->kem_privatekey = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            KEM_PRIVATEKEY_BYTES,
            sizeof(uint8_t)
            );
    security->kem_publickey = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            KEM_PUBLICKEY_BYTES,
            sizeof(uint8_t)
            );
    security->kem_ciphertext = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            KEM_CIPHERTEXT_BYTES,
            sizeof(uint8_t)
            );
    security->kem_sharedsecret = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            KEM_SHAREDSECRET_BYTES,
            sizeof(uint8_t)
            );
    security->aes_key = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            HASHES_BYTES,
            sizeof(uint8_t)
            );
    security->mac_key = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            HASHES_BYTES,
            sizeof(uint8_t)
            );
    security->local_nonce = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            AES_NONCE_BYTES,
            sizeof(uint8_t)
            );
    security->remote_nonce = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            AES_NONCE_BYTES,
            sizeof(uint8_t)
            );
    security->local_ctr = (uint32_t)0;
    security->remote_ctr = (uint32_t)0;
    security->local_info_nonce = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            AES_NONCE_BYTES,
            sizeof(uint8_t)
            );
    security->remote_info_nonce = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            AES_NONCE_BYTES,
            sizeof(uint8_t)
            );
    security->local_info_ctr = (uint32_t)0;
    security->remote_info_ctr = (uint32_t)0;
    security->local_data_req_nonce = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            AES_NONCE_BYTES,
            sizeof(uint8_t)
            );
    security->remote_data_req_nonce = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
            &ctx->oritlsf_pool,
            AES_NONCE_BYTES,
            sizeof(uint8_t)
            );
    security->local_data_req_ctr = (uint32_t)0;
    security->remote_data_req_ctr = (uint32_t)0;
    for (uint16_t illp=0;illp<PARALLEL_DATA_WINDOW_SIZE;++illp) {
		security->local_data_nonce[illp] = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
			    &ctx->oritlsf_pool,
			    AES_NONCE_BYTES,
			    sizeof(uint8_t)
		        );
		security->remote_data_nonce[illp] = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__,
			    &ctx->oritlsf_pool,
			    AES_NONCE_BYTES,
			    sizeof(uint8_t)
		        );
		security->local_data_ctr[illp] = (uint32_t)0;
		security->remote_data_ctr[illp] = (uint32_t)0;
	}
	if (KEM_GENERATE_KEYPAIR(security->kem_publickey, single_session->kem_privatekey) != 0) {
        LOG_ERROR("%sFailed to KEM_GENERATE_KEYPAIR.", ctx->label);
        return FAILURE;
    }
    return SUCCESS;
}

static inline void cleanup_cow_session(worker_context_t *ctx, cow_c_session_t *single_session) {
    //----------------------------------------------------------------------
    cleanup_control_packet(ctx, &single_session->hello1, true, true);
    cleanup_control_packet(ctx, &single_session->hello2, true, true);
    cleanup_control_packet(ctx, &single_session->hello3, true, true);
    cleanup_control_packet(ctx, &single_session->hello4, true, true);
    //----------------------------------------------------------------------
    cleanup_control_packet(ctx, &single_session->heartbeat.heartbeat, true, true);
    cleanup_control_packet_ack(&ctx->oritlsf_pool, &single_session->heartbeat.heartbeat_ack, true, true);
    single_session->heartbeat.heartbeat_interval = (double)0;
    single_session->heartbeat.last_send_heartbeat_interval = (double)0;
    single_session->heartbeat.heartbeat_cnt = 0x00;
    if (single_session->heartbeat.heartbeat_sender_timer_id.event) {
        oritw_remove_event(ctx->label, &ctx->oritlsf_pool, &ctx->async, &ctx->timer, &single_session->heartbeat.heartbeat_sender_timer_id.event);
        single_session->heartbeat.heartbeat_sender_timer_id.id = 0ULL;
        single_session->heartbeat.heartbeat_sender_timer_id.delay_us = 0.0;
        single_session->heartbeat.heartbeat_sender_timer_id.event_type = TE_UNKNOWN;
    }
#if defined(ACCRCY_TEST)
    if (single_session->heartbeat.heartbeat_openner_timer_id.event) {
        oritw_remove_event(ctx->label, &ctx->oritlsf_pool, &ctx->async, &ctx->timer, &single_session->heartbeat.heartbeat_openner_timer_id.event);
        single_session->heartbeat.heartbeat_openner_timer_id.id = 0ULL;
        single_session->heartbeat.heartbeat_openner_timer_id.delay_us = 0.0;
        single_session->heartbeat.heartbeat_openner_timer_id.event_type = TE_UNKNOWN;
    }
#endif
    //----------------------------------------------------------------------
    cleanup_oricle_double(&ctx->oritlsf_pool, single_session->retry);
    cleanup_oricle_double(&ctx->oritlsf_pool, single_session->rtt);
    cleanup_oricle_long_double(&ctx->oritlsf_pool, single_session->avgtt);
    cleanup_oricle_double(&ctx->oritlsf_pool, single_session->healthy);
    orilink_identity_t *identity = single_session->identity;
    orilink_security_t *security = single_session->security;
    identity->id_connection = 0xffffffffffffffff;
    memset(&identity->remote_addr, 0, sizeof(struct sockaddr_in6));
    identity->remote_wot = UNKNOWN;
    identity->remote_index = 0xFF;
    identity->remote_session_index = 0xFF;
    identity->remote_id = 0xffffffffffffffff;
    identity->local_wot = UNKNOWN;
    identity->local_index = 0xFF;
    identity->local_session_index = 0xFF;
    identity->local_id = 0xffffffffffffffff;
    memset(single_session->kem_privatekey, 0, KEM_PRIVATEKEY_BYTES);
    memset(security->kem_publickey, 0, KEM_PUBLICKEY_BYTES);
    memset(security->kem_ciphertext, 0, KEM_CIPHERTEXT_BYTES);
    memset(security->kem_sharedsecret, 0, KEM_SHAREDSECRET_BYTES);
    memset(security->aes_key, 0, HASHES_BYTES);
    memset(security->mac_key, 0, HASHES_BYTES);
    memset(security->local_nonce, 0, AES_NONCE_BYTES);
    security->local_ctr = (uint32_t)0;
    memset(security->remote_nonce, 0, AES_NONCE_BYTES);
    security->remote_ctr = (uint32_t)0;
    memset(security->local_info_nonce, 0, AES_NONCE_BYTES);
    security->local_info_ctr = (uint32_t)0;
    memset(security->remote_info_nonce, 0, AES_NONCE_BYTES);
    security->remote_info_ctr = (uint32_t)0;
    memset(security->local_data_req_nonce, 0, AES_NONCE_BYTES);
    security->local_data_req_ctr = (uint32_t)0;
    memset(security->remote_data_req_nonce, 0, AES_NONCE_BYTES);
    security->remote_data_req_ctr = (uint32_t)0;
    for (uint16_t illp=0;illp<PARALLEL_DATA_WINDOW_SIZE;++illp) {
		memset(security->local_data_nonce[illp], 0, AES_NONCE_BYTES);
		security->local_data_ctr[illp] = (uint32_t)0;
		memset(security->remote_data_nonce[illp], 0, AES_NONCE_BYTES);
		security->remote_data_ctr[illp] = (uint32_t)0;
	}
    oritlsf_free(&ctx->oritlsf_pool, (void **)&single_session->kem_privatekey);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&security->kem_publickey);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&security->kem_ciphertext);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&security->kem_sharedsecret);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&security->aes_key);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&security->mac_key);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&security->local_nonce);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&security->remote_nonce);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&security->local_info_nonce);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&security->remote_info_nonce);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&security->local_data_req_nonce);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&security->remote_data_req_nonce);
    for (uint16_t illp=0;illp<PARALLEL_DATA_WINDOW_SIZE;++illp) {
		oritlsf_free(&ctx->oritlsf_pool, (void **)&security->local_data_nonce[illp]);
		oritlsf_free(&ctx->oritlsf_pool, (void **)&security->remote_data_nonce[illp]);
	}
    oritlsf_free(&ctx->oritlsf_pool, (void **)&single_session->metrics);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&single_session->retry);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&single_session->rtt);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&single_session->healthy);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&single_session->avgtt);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&single_session->identity);
    oritlsf_free(&ctx->oritlsf_pool, (void **)&single_session->security);
}

#endif
