#ifndef IPC_PROTOCOL_H
#define IPC_PROTOCOL_H

#include "constants.h"
#include "oritlsf.h"
#include "pqc.h"
#include "types.h"
#include <netinet/in.h>
#include <stdint.h>

typedef enum {
    IPC_WORKER_MASTER_HELLO1 = (uint8_t)0x00,
    IPC_MASTER_WORKER_HELLO1_ACK = (uint8_t)0x01,
    IPC_WORKER_MASTER_HELLO2 = (uint8_t)0x02,
    IPC_MASTER_WORKER_HELLO2_ACK = (uint8_t)0x03,

    IPC_WORKER_MASTER_DISCONNECT = (uint8_t)0xec,
    IPC_LOGIC_MASTER_TIMESYNC = (uint8_t)0xed,
    IPC_MASTER_LOGIC_LISTAB = (uint8_t)0xee,
    IPC_MASTER_WORKER_INFO_JABATAN = (uint8_t)0xef,
    IPC_MASTER_LOGIC_TIMESYNC = (uint8_t)0xf0,
    IPC_LOGIC_MASTER_LISTAB = (uint8_t)0xf1,
    IPC_MASTER_LOGIC_IDCONN = (uint8_t)0xf2,
    IPC_LOGIC_COW_SESSION = (uint8_t)0xf3,
    IPC_LOGIC_LOGIC_LISTAB = (uint8_t)0xf4,
    IPC_LOGIC_LOGIC_TIMESYNC = (uint8_t)0xf5,
    IPC_JABATAN_JOBDESK = (uint8_t)0xf6,
    IPC_WORKER_WORKER_INFO_JABATAN = (uint8_t)0xf7,
    IPC_WORKER_MASTER_INFO_JABATAN = (uint8_t)0xf8,
    IPC_WORKER_WORKER_DATA = (uint8_t)0xf9,
    IPC_WORKER_WORKER_INFO = (uint8_t)0xfa,
    IPC_WORKER_MASTER_INFO = (uint8_t)0xfb,
    IPC_UDP_DATA = (uint8_t)0xfc,
    IPC_UDP_DATA_ACK = (uint8_t)0xfd,
    IPC_WORKER_MASTER_HEARTBEAT = (uint8_t)0xfe,
    IPC_MASTER_WORKER_INFO = (uint8_t)0xff
} ipc_protocol_type_t;

typedef struct {
    uint8_t session_index;
    uint64_t try_count;
    double rtt;
} ipc_worker_master_disconnect_t;

typedef struct {
    uint8_t session_index;
    uint8_t first_start;
    uint64_t next_timesync_deadline;
} ipc_logic_master_timesync_t;

typedef struct {
    listop_type_t operation_type;
    uint64_t id_connection;
    struct sockaddr_in6 remote_addr;
    uint64_t try_count;
    double rtt;
    uint8_t retry_first_check;
    uint8_t retry_kalman_initialized_count;
    double retry_initial_value;
    double retry_temp_ewma_value;
    double retry_value_prediction;
    uint8_t rtt_first_check;
    uint8_t rtt_kalman_initialized_count;
    double rtt_initial_value;
    double rtt_temp_ewma_value;
    double rtt_value_prediction;
    uint16_t retry_samples_len;
    uint16_t rtt_samples_len;
    double kalman_calibration_samples[];
} ipc_master_logic_listab_t;

typedef struct {
    jabatan_t jabatan;
} ipc_master_worker_info_jabatan_t;

typedef struct {
    uint8_t first_start;
    uint64_t next_timesync_deadline;
} ipc_master_logic_timesync_t;

typedef struct {
    uint8_t session_index;
    info_type_t flag;
} ipc_worker_master_info_t;

typedef struct {
    uint8_t session_index;
    jabatan_t jabatan;
} ipc_worker_master_info_jabatan_t;

typedef struct {
    worker_type_t src_wot;
    uint8_t src_index;
    uint8_t src_session_index;
    worker_type_t dst_wot;
    uint8_t dst_index;
    uint8_t dst_session_index;
    info_type_t flag;
} ipc_worker_worker_info_t;

typedef struct {
    worker_type_t src_wot;
    uint8_t src_index;
    uint8_t src_session_index;
    worker_type_t dst_wot;
    uint8_t dst_index;
    uint8_t dst_session_index;
    uint8_t last_task_finished;
} ipc_jabatan_jobdesk_t;

typedef struct {
    worker_type_t src_wot;
    uint8_t src_index;
    uint8_t src_session_index;
    worker_type_t dst_wot;
    uint8_t dst_index;
    uint8_t dst_session_index;
    jabatan_t jabatan;
} ipc_worker_worker_info_jabatan_t;

typedef struct {
    worker_type_t src_wot;
    uint8_t src_index;
    uint8_t src_session_index;
    worker_type_t dst_wot;
    uint8_t dst_index;
    uint8_t dst_session_index;
    uint8_t first_start;
    uint64_t next_timesync_deadline;
} ipc_logic_logic_timesync_t;

typedef struct {
    worker_type_t src_wot;
    uint8_t src_index;
    uint8_t src_session_index;
    worker_type_t dst_wot;
    uint8_t dst_index;
    uint8_t dst_session_index;
    listop_type_t operation_type;
    uint64_t id_connection;
    struct sockaddr_in6 remote_addr;
    uint64_t try_count;
    double rtt;
} ipc_logic_logic_listab_t;

typedef struct {
    uint8_t session_index;
    listop_type_t operation_type;
    uint64_t id_connection;
    struct sockaddr_in6 remote_addr;
    uint64_t try_count;
    double rtt;
} ipc_logic_master_listab_t;

typedef struct {
    worker_type_t src_wot;
    uint8_t src_index;
    uint8_t src_session_index;
    worker_type_t dst_wot;
    uint8_t dst_index;
    uint8_t dst_session_index;
    uint8_t session_index;
    cowsession_type_t connection_type;
    uint64_t id_connection;
    struct sockaddr_in6 remote_addr;
} ipc_logic_cow_session_t;

typedef struct {
    idcop_type_t operation_type;
    cowsession_type_t connection_type;
    uint64_t id_connection;
    struct sockaddr_in6 remote_addr;
    worker_type_t src_wot;
    uint8_t src_index;
    uint8_t src_session_index;
    double rtt;
} ipc_master_logic_idconn_t;

typedef struct {
    worker_type_t src_wot;
    uint8_t src_index;
    uint8_t src_session_index;
    worker_type_t dst_wot;
    uint8_t dst_index;
    uint8_t dst_session_index;
    ipcdata_type_t datatype;
    uint16_t len;
    //----------------------------------------------------------------------
    //FAM (Flexible Array Member)
    //----------------------------------------------------------------------
    uint8_t data[];
    //----------------------------------------------------------------------
} ipc_worker_worker_data_t;

typedef struct {
    uint8_t session_index;
    uint8_t orilink_protocol;
    uint8_t trycount;
    uint8_t inc_ctr;
    struct sockaddr_in6 remote_addr;
    uint16_t len;
    //----------------------------------------------------------------------
    //FAM (Flexible Array Member)
    //----------------------------------------------------------------------
    uint8_t data[];
    //----------------------------------------------------------------------
} ipc_udp_data_t;

typedef struct {
    uint8_t session_index;
    uint8_t orilink_protocol;
    uint8_t trycount;
    uint8_t inc_ctr;
    status_t status;
} ipc_udp_data_ack_t;

typedef struct {
    info_type_t flag;
} ipc_master_worker_info_t;

typedef struct {
    double hb_interval;
} ipc_worker_master_heartbeat_t;

typedef struct {
    uint8_t kem_publickey[KEM_PUBLICKEY_BYTES];
} ipc_worker_master_hello1_t;

typedef struct {
    uint8_t encrypted_wot_index[AES_NONCE_BYTES + sizeof(uint8_t) + sizeof(uint8_t) + AES_TAG_BYTES];
} ipc_worker_master_hello2_t;

typedef struct {
    uint8_t nonce[AES_NONCE_BYTES];
    uint8_t kem_ciphertext[KEM_CIPHERTEXT_BYTES];
} ipc_master_worker_hello1_ack_t;

typedef struct {
    uint8_t encrypted_wot_index[sizeof(uint8_t) + sizeof(uint8_t) + AES_TAG_BYTES];
} ipc_master_worker_hello2_ack_t;

typedef struct {
    uint8_t mac[AES_TAG_BYTES];
    uint32_t ctr;
    uint8_t version[IPC_VERSION_BYTES];
    ipc_protocol_type_t type;
    worker_type_t wot;
    uint8_t index;
    union {
        ipc_worker_worker_info_t *ipc_worker_worker_info;
        ipc_worker_worker_info_jabatan_t *ipc_worker_worker_info_jabatan;
        ipc_jabatan_jobdesk_t *ipc_jabatan_jobdesk;
        ipc_logic_logic_timesync_t *ipc_logic_logic_timesync;
        ipc_logic_logic_listab_t *ipc_logic_logic_listab;
        ipc_logic_master_listab_t *ipc_logic_master_listab;
        ipc_logic_cow_session_t *ipc_logic_cow_session;
        ipc_worker_worker_data_t *ipc_worker_worker_data;
        ipc_worker_master_info_t *ipc_worker_master_info;
        ipc_worker_master_disconnect_t *ipc_worker_master_disconnect;
        ipc_worker_master_info_jabatan_t *ipc_worker_master_info_jabatan;
        ipc_master_worker_info_t *ipc_master_worker_info;
        ipc_master_worker_info_jabatan_t *ipc_master_worker_info_jabatan;
        ipc_worker_master_heartbeat_t *ipc_worker_master_heartbeat;
        ipc_master_logic_idconn_t *ipc_master_logic_idconn;
        ipc_master_logic_listab_t *ipc_master_logic_listab;
        ipc_logic_master_timesync_t *ipc_logic_master_timesync;
        ipc_master_logic_timesync_t *ipc_master_logic_timesync;
        ipc_udp_data_t *ipc_udp_data;
        ipc_udp_data_ack_t *ipc_udp_data_ack;
        ipc_worker_master_hello1_t *ipc_worker_master_hello1;
        ipc_master_worker_hello1_ack_t *ipc_master_worker_hello1_ack;
        ipc_worker_master_hello2_t *ipc_worker_master_hello2;
        ipc_master_worker_hello2_ack_t *ipc_master_worker_hello2_ack;
    } payload;
} ipc_protocol_t;

typedef struct ipc_protocol_queue_t {
    worker_type_t wot;
    uint8_t index;
    int *uds_fd;
    et_buffer_t *buffer;
    ipc_protocol_t *p;
    struct ipc_protocol_queue_t *next;
    struct ipc_protocol_queue_t *prev;
} ipc_protocol_queue_t;
//Huruf_besar biar selalu ingat karena akan sering digunakan
static inline void CLOSE_IPC_PROTOCOL(oritlsf_pool_t *pool, ipc_protocol_t **protocol_ptr) {
    if (protocol_ptr != NULL && *protocol_ptr != NULL) {
        ipc_protocol_t *x = *protocol_ptr;
        if (x) {
            if (x->type == IPC_WORKER_MASTER_HEARTBEAT) {
                oritlsf_free(pool, (void **)&x->payload.ipc_worker_master_heartbeat);
            } else if (x->type == IPC_MASTER_WORKER_INFO) {
                oritlsf_free(pool, (void **)&x->payload.ipc_master_worker_info);
            } else if (x->type == IPC_WORKER_MASTER_INFO) {
                oritlsf_free(pool, (void **)&x->payload.ipc_worker_master_info);
            } else if (x->type == IPC_WORKER_MASTER_DISCONNECT) {
                oritlsf_free(pool, (void **)&x->payload.ipc_worker_master_disconnect);
            } else if (x->type == IPC_WORKER_MASTER_INFO_JABATAN) {
                oritlsf_free(pool, (void **)&x->payload.ipc_worker_master_info_jabatan);
            } else if (x->type == IPC_WORKER_WORKER_INFO) {
                oritlsf_free(pool, (void **)&x->payload.ipc_worker_worker_info);
            } else if (x->type == IPC_WORKER_WORKER_INFO_JABATAN) {
                oritlsf_free(pool, (void **)&x->payload.ipc_worker_worker_info_jabatan);
            } else if (x->type == IPC_JABATAN_JOBDESK) {
                oritlsf_free(pool, (void **)&x->payload.ipc_jabatan_jobdesk);
            } else if (x->type == IPC_LOGIC_LOGIC_TIMESYNC) {
                oritlsf_free(pool, (void **)&x->payload.ipc_logic_logic_timesync);
            } else if (x->type == IPC_LOGIC_LOGIC_LISTAB) {
                oritlsf_free(pool, (void **)&x->payload.ipc_logic_logic_listab);
            } else if (x->type == IPC_LOGIC_MASTER_LISTAB) {
                oritlsf_free(pool, (void **)&x->payload.ipc_logic_master_listab);
            } else if (x->type == IPC_LOGIC_COW_SESSION) {
                oritlsf_free(pool, (void **)&x->payload.ipc_logic_cow_session);
            } else if (x->type == IPC_MASTER_LOGIC_IDCONN) {
                oritlsf_free(pool, (void **)&x->payload.ipc_master_logic_idconn);
            } else if (x->type == IPC_LOGIC_MASTER_TIMESYNC) {
                oritlsf_free(pool, (void **)&x->payload.ipc_logic_master_timesync);
            } else if (x->type == IPC_MASTER_LOGIC_TIMESYNC) {
                oritlsf_free(pool, (void **)&x->payload.ipc_master_logic_timesync);
            } else if (x->type == IPC_MASTER_LOGIC_LISTAB) {
                oritlsf_free(pool, (void **)&x->payload.ipc_master_logic_listab);
            } else if (x->type == IPC_MASTER_WORKER_INFO_JABATAN) {
                oritlsf_free(pool, (void **)&x->payload.ipc_master_worker_info_jabatan);
            } else if (x->type == IPC_WORKER_WORKER_DATA) {
                oritlsf_free(pool, (void **)&x->payload.ipc_worker_worker_data);
            } else if (x->type == IPC_UDP_DATA) {
                oritlsf_free(pool, (void **)&x->payload.ipc_udp_data);
            } else if (x->type == IPC_UDP_DATA_ACK) {
                oritlsf_free(pool, (void **)&x->payload.ipc_udp_data_ack);
            } else if (x->type == IPC_WORKER_MASTER_HELLO1) {
                memset(x->payload.ipc_worker_master_hello1->kem_publickey, 0, KEM_PUBLICKEY_BYTES);
                oritlsf_free(pool, (void **)&x->payload.ipc_worker_master_hello1);
            } else if (x->type == IPC_MASTER_WORKER_HELLO1_ACK) {
                memset(x->payload.ipc_master_worker_hello1_ack->nonce, 0, AES_NONCE_BYTES);
                memset(x->payload.ipc_master_worker_hello1_ack->kem_ciphertext, 0, KEM_CIPHERTEXT_BYTES);
                oritlsf_free(pool, (void **)&x->payload.ipc_master_worker_hello1_ack);
            } else if (x->type == IPC_WORKER_MASTER_HELLO2) {
                memset(x->payload.ipc_worker_master_hello2->encrypted_wot_index, 0, AES_NONCE_BYTES + sizeof(uint8_t) + sizeof(uint8_t) + AES_TAG_BYTES);
                oritlsf_free(pool, (void **)&x->payload.ipc_worker_master_hello2);
            } else if (x->type == IPC_MASTER_WORKER_HELLO2_ACK) {
                memset(x->payload.ipc_master_worker_hello2_ack->encrypted_wot_index, 0, sizeof(uint8_t) + sizeof(uint8_t) + AES_TAG_BYTES);
                oritlsf_free(pool, (void **)&x->payload.ipc_master_worker_hello2_ack);
            }
        }
        oritlsf_free(pool, (void **)protocol_ptr);
    }
}

typedef struct {
    uint8_t *recv_buffer;
    uint32_t n;
    uint8_t mac[AES_TAG_BYTES];
    uint32_t ctr;
    uint8_t version[IPC_VERSION_BYTES];
    ipc_protocol_type_t type;
    worker_type_t wot;
    uint8_t index;
} ipc_raw_protocol_t;
//Huruf_besar biar selalu ingat karena akan sering digunakan
static inline void CLOSE_IPC_RAW_PROTOCOL(oritlsf_pool_t *pool, ipc_raw_protocol_t **protocol_ptr) {
    if (protocol_ptr != NULL && *protocol_ptr != NULL) {
        if (*protocol_ptr) oritlsf_free(pool, (void **)&((*protocol_ptr)->recv_buffer));
        oritlsf_free(pool, (void **)protocol_ptr);
    }
}

typedef struct {
    ipc_protocol_t *r_ipc_protocol_t;
    status_t status;
} ipc_protocol_t_status_t;

typedef struct {
    ipc_raw_protocol_t *r_ipc_raw_protocol_t;
    status_t status;
} ipc_raw_protocol_t_status_t;

#endif
