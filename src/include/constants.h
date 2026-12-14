#ifndef CONSTANTS_H
#define CONSTANTS_H

#define MAX_EVENTS 1000
#define MAX_BOOTSTRAP_NODES 313
#define MAX_BOOTSTRAP_FILE_SIZE (100 * 1024)

#define MAX_SIO_WORKERS 2
#define MAX_LOGIC_WORKERS 6
#define MAX_COW_WORKERS 6
#define MAX_DBR_WORKERS 6
#define MAX_DBW_WORKERS 1
#define MAX_CONNECTION_PER_SIO_WORKER 25
#define MAX_CONNECTION_PER_COW_WORKER 55
#define MAX_MASTER_SIO_SESSIONS (MAX_SIO_WORKERS * MAX_CONNECTION_PER_SIO_WORKER)
#define MAX_MASTER_COW_SESSIONS (MAX_COW_WORKERS * MAX_CONNECTION_PER_COW_WORKER)
#define MAX_DOWNSTREAM_NODES_LIMIT 25

#define MAX_IRJEN_JOBDESK 10
#define MAX_PRESIDEN_JOBDESK 10
#define MAX_AB_JOBDESK 10
#define MAX_NOBODY_JOBDESK 10

#define MASTER_ARENA_SIZE (5 * 1024 * 1024)
#define WORKER_ARENA_SIZE (10 * 1024 * 1024)

/* Database directories are created in the current working directory. */
#define NODEKEYS_PATH "./nodekeys"
#define NODEKEYS_MAPSIZE (10ULL * 1024ULL * 1024ULL)
#define NODEKEYS_TABLES 1
#define NODEKEYS_KEYS_NAME "keys"
#define KEYS_VERSION_MAJOR 0x00
#define KEYS_VERSION_MINOR 0x02

#define DATAAB_PATH "./dataab"
#define DATAAB_MAPSIZE -1
#define DATAAB_TABLES 1
#define DATAAB_METRICS_NAME "metrics"
#define METRICS_VERSION_MAJOR 0x00
#define METRICS_VERSION_MINOR 0x02

#define DATABASE_PATH "./database"
#define DATABASE_MAPSIZE -2
#define DATABASE_TABLES 64
#define DATABASE_ERA_NAME "era"
#define DATABASE_PKHASH_NAME "pkhash"
#define ERA_VERSION_MAJOR 0x00
#define ERA_VERSION_MINOR 0x02


#define AB_COUNT 10
#define DPR_COUNT 10

#define PARALLEL_DATA_WINDOW_SIZE 256

#define ORILINK_DECRYPT_HEADER
//#undef ORILINK_DECRYPT_HEADER
#define ACCRCY_TEST
#undef ACCRCY_TEST
#define LONGINTV_TEST
#undef LONGINTV_TEST

#define MAX_TIMER_SHARD 15
#define WHEEL_SIZE 1024
#define MIN_GAP_US 1000
//----------------------------------------------------------------------
#define KALMAN_CALIBRATION_SAMPLES 50
//----------------------------------------------------------------------
#define MAX_RETRY_CNT 5
#define MIN_RETRY_SEC 1
//----------------------------------------------------------------------
#define NODE_HEARTBEAT_INTERVAL 0.020
#define NODE_CHECK_HEALTHY_X 3
//----------------------------------------------------------------------
#define NODE_CHECK_HEALTHY NODE_CHECK_HEALTHY_X * 2 * NODE_HEARTBEAT_INTERVAL
//----------------------------------------------------------------------
#define WORKER_HEARTBEAT_INTERVAL 5
#define WORKER_CHECK_HEALTHY_X 3
#define WORKER_CHECK_HEALTHY WORKER_CHECK_HEALTHY_X * WORKER_HEARTBEAT_INTERVAL
//----------------------------------------------------------------------
#define JITTER_PERCENTAGE 0.2
#define RAND_MAX_DOUBLE ((double)RAND_MAX)
#define INITIAL_MILISECONDS_PER_UNIT 5
//----------------------------------------------------------------------
// rekeying tiap 24 jam
// berdasarkan hb timer (15 detik) * 5760 = 86400 detik = 24 jam
//----------------------------------------------------------------------
#define REKEYING_HB_TIMES 5760
//----------------------------------------------------------------------
#define WORKER_RECREATE_SEC 1

#define IPV6_ADDRESS_LEN 16
#define IPV4_ADDRESS_LEN 4
#define SOCKADDR_IN6_SIZE (2 + 2 + 4 + 16 + 4)
#define DOUBLE_ARRAY_SIZE 8
#define LONG_DOUBLE_ARRAY_SIZE 27

#define IPC_LENGTH_PREFIX_BYTES sizeof(uint32_t)

#define IPC_VERSION_BYTES 2
#define IPC_VERSION_MAJOR 0x00
#define IPC_VERSION_MINOR 0x01

#define KALMAN_ALPHA_EWMA 0.2
#define HEALTHY_THRESHOLD 75

#define HASHES_BYTES 32
//#define AES_NONCE_BYTES 12
//#define AES_IV_BYTES 16
//#define AES_TAG_BYTES 16
#define AES_NONCE_BYTES 8
#define AES_IV_BYTES 12
#define AES_TAG_BYTES 16

#define MAX_RTT_SEC 1
//======================================================================
// OriLink
//======================================================================
#define ORILINK_VERSION_BYTES 2
#define ORILINK_VERSION_MAJOR 0x00
#define ORILINK_VERSION_MINOR 0x01
#define ORILINK_AB_PORT 29876
//======================================================================
// 1200 Paling aman dari fragmentasi
//======================================================================
#define ORILINK_MAX_PACKET_SIZE 1200
#define IPC_MAX_PACKET_SIZE (1024 * 1024)

#define MAX_SESSIONS 10
#define MAX_EPOLL_EVENTS 10
#define PACKET_TIMEOUT_SEC 2
#define CUBIC_BETA 0.7
#define CUBIC_C 0.4
#define NUM_STREAMS 2

#define MAX_PAYLOAD_SIZE 1384
#define KEEPALIVE_INTERVAL_SEC 15

#define RTT_ALPHA 0.125
#define RTT_BETA  0.25
#define RTO_MIN   0.2
#define RTO_MAX   60.0
//======================================================================
#define ORISORT_THRESHOLD_INSERTION 32
#define ORISORT_THRESHOLD_SHELL 100

#define NODE_VERSION 1
#define NODE_FILE_MAGIC "NODEKEYS"
#define NODE_KEYFILE_PATH DATABASE_PATH "/NODE.keys"

#endif
