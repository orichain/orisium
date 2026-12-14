#ifndef WORKERS_CONTEXT_H
#define WORKERS_CONTEXT_H

#include "async.h"
#include "ipc/protocol.h"
#include "kalman.h"
#include "orilink/protocol.h"
#include "oritw.h"
#include "oritw/timer_id.h"
#include "types.h"
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    double hb_interval;
    double sum_hb_interval;
    double count_ack;
    uint64_t last_ack;
    uint64_t last_checkhealthy;
    uint64_t last_task_started;
    uint64_t last_task_finished;
    uint64_t longest_task_time;
} node_metrics_t;

typedef struct {
    bool sent;
    uint8_t sent_try_count;
    uint64_t sent_time;
    timer_id_t retry_timer_id;
    bool ack_rcvd;
    uint64_t ack_rcvd_time;
    p8zs_t *udp_data;
} packet_t;

typedef struct {
    bool rcvd;
    uint64_t rcvd_time;
    bool ack_sent;
    uint8_t ack_sent_try_count;
    uint64_t ack_sent_time;
    uint8_t last_trycount;
    p8zs_t *udp_data;
} packet_ack_t;

typedef struct {
    packet_t heartbeat;
    packet_ack_t heartbeat_ack;
    double heartbeat_interval;
    double last_send_heartbeat_interval;
    uint8_t heartbeat_cnt;
    timer_id_t heartbeat_sender_timer_id;
#if defined(ACCRCY_TEST)
    timer_id_t heartbeat_openner_timer_id;
#endif
} packet_heartbeat_t;

typedef struct {
    packet_t data;
    packet_ack_t clrbuff_ack;
    double interval;
    double last_send_interval;
    timer_id_t data_sender_timer_id;

} packet_data_sender_t;

typedef struct {
    packet_t clrbuff;
    packet_ack_t data_ack;
    double interval;
    double last_send_interval;
    timer_id_t clrbuff_sender_timer_id;
} packet_data_receiver_t;

typedef struct {
    packet_data_sender_t sender;
    packet_data_receiver_t receiver;
} packet_data_t;

typedef packet_data_t packet_datas_t[PARALLEL_DATA_WINDOW_SIZE];

typedef struct {
    //======================================================================
    // IDENTITY & SECURITY
    //======================================================================
	orilink_identity_t *identity;
	orilink_security_t *security;
    //======================================================================
    // HELLO
    //======================================================================
    packet_ack_t hello1_ack;
    packet_ack_t hello2_ack;
    packet_ack_t hello3_ack;
    packet_ack_t hello4_ack;
    //======================================================================
    // HEARTBEAT
    //======================================================================
    packet_heartbeat_t heartbeat;
    //======================================================================
    // DATA
    //======================================================================
    packet_datas_t data;
    //----------------------------------------------------------------------
    node_metrics_t *metrics;
    //======================================================================
    // ORICLE
    //======================================================================
	oricle_double_t *rtt;
    oricle_double_t *retry;
    oricle_double_t *healthy;
    oricle_long_double_t *avgtt;
} sio_c_session_t;

typedef struct {
    //======================================================================
    // IDENTITY & SECURITY
    //======================================================================
	orilink_identity_t *identity;
	uint8_t *kem_privatekey;
	orilink_security_t *security;
    //======================================================================
    // HELLO
    //======================================================================
    packet_t hello1;
    packet_t hello2;
    packet_t hello3;
    packet_t hello4;
    //======================================================================
    // HEARTBEAT
    //======================================================================
    packet_heartbeat_t heartbeat;
    //======================================================================
    // DATA
    //======================================================================
    packet_datas_t data;
    //----------------------------------------------------------------------
    node_metrics_t *metrics;
    //======================================================================
    // ORICLE
    //======================================================================
	oricle_double_t *rtt;
    oricle_double_t *retry;
    oricle_double_t *healthy;
    oricle_long_double_t *avgtt;
} cow_c_session_t;

typedef struct {
    int pid;
    worker_type_t *wot;
    uint8_t *index;
    jabatan_t jabatan;
    uint8_t first_start;
    uint64_t next_timesync_deadline;
    int *master_uds_fd;
    sig_atomic_t shutdown_requested;
    async_type_t async;
    async_timer_t heartbeat_timer;
    char *label;
    uint8_t *kem_privatekey;
    uint8_t *kem_publickey;
    uint8_t *kem_ciphertext;
    uint8_t *kem_sharedsecret;
    uint8_t *aes_key;
    uint8_t *mac_key;
    uint8_t *local_nonce;
    uint32_t local_ctr;
    uint8_t *remote_nonce;
    uint32_t remote_ctr;
    bool hello1_sent;
    bool hello1_ack_rcvd;
    bool hello2_sent;
    bool hello2_ack_rcvd;
    bool is_rekeying;
    ipc_protocol_queue_t *rekeying_queue_head;
    ipc_protocol_queue_t *rekeying_queue_tail;
    ori_timer_wheels_t timer;
    et_buffer_t *buffer;
    uint8_t *arena_buffer;
    oritlsf_pool_t oritlsf_pool;
} worker_context_t;

#endif
