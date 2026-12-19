#ifndef TYPES_H
#define TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

typedef enum {
    //----------------------------------------------------------------------
    SUCCESS = (uint8_t)0x00,
    //----------------------------------------------------------------------
    SUCCESS_WRKSRDY = (uint8_t)0x01,
    SUCCESS_EAGNEWBLK = (uint8_t)0x02,
    //----------------------------------------------------------------------
    FAILURE_NOTFOUND = (uint8_t)0xe5,
    FAILURE_IVLDTRY = (uint8_t)0xe6,
    FAILURE_MAXTRY = (uint8_t)0xe7,
    //----------------------------------------------------------------------
    FAILURE_EBADF = (uint8_t)0xe8,
    FAILURE_CTRMSMTCH = (uint8_t)0xe9,
    FAILURE_MACMSMTCH = (uint8_t)0xea,
    FAILURE_DIFCLID = (uint8_t)0xeb,
    FAILURE_IVLDHDLD = (uint8_t)0xec,
    FAILURE_CHKSUM = (uint8_t)0xed,
    FAILURE_OPYLD = (uint8_t)0xee,
    FAILURE_IVLDMODE = (uint8_t)0xef,
    FAILURE_DPLCT = (uint8_t)0xf0,
    FAILURE_OPNFL = (uint8_t)0xf1,
    FAILURE_NDFLMGC = (uint8_t)0xf2,
    FAILURE_RATELIMIT = (uint8_t)0xf3,
    FAILURE_IVLDPORT = (uint8_t)0xf3,
    FAILURE_IVLDIP = (uint8_t)0xf4,
    FAILURE_NOSLOT = (uint8_t)0xf5,
    FAILURE_MAXREACHD = (uint8_t)0xf6,
    FAILURE_ALRDYCONTD = (uint8_t)0xf7,
    FAILURE_EAGNEWBLK = (uint8_t)0xf8,
    FAILURE_EINTR = (uint8_t)0xf9,
    FAILURE_BAD_PROTOCOL = (uint8_t)0xfa,
    FAILURE_NOMEM = (uint8_t)0xfb,
    FAILURE_IPYLD = (uint8_t)0xfc,
    FAILURE_OOBUF = (uint8_t)0xfd,
    FAILURE_OOIDX = (uint8_t)0xfe,
    //----------------------------------------------------------------------
    FAILURE = (uint8_t)0xff
        //----------------------------------------------------------------------
} status_t;

typedef enum {
    UNKNOWN = (uint8_t)0x00,
    SIO = (uint8_t)0x01,
    LOGIC = (uint8_t)0x02,
    COW = (uint8_t)0x03,
    DBR = (uint8_t)0x04,
    DBW = (uint8_t)0x05
} worker_type_t;

static inline const char *get_worker_name(worker_type_t wot) {
    switch (wot) {
        case SIO: {
                      return "SIO";
                  }
        case LOGIC: {
                        return "LOGIC";
                    }
        case COW: {
                      return "COW";
                  }
        case DBR: {
                      return "DBR";
                  }
        case DBW: {
                      return "DBW";
                  }
        default:
                  return "UNKNOWN";
    }
}

typedef enum {
    NOBODY = (uint8_t)0x00,
    IRJEN = (uint8_t)0x01,
    PRESIDEN = (uint8_t)0x02,
    AB = (uint8_t)0x03
} jabatan_t;

typedef enum {
    LOP_ADD = (uint8_t)0x00,
    LOP_EDIT = (uint8_t)0x01,
    LOP_DELETE = (uint8_t)0x02
} listop_type_t;

typedef enum {
    IOP_ADD = (uint8_t)0x00,
    IOP_DELETE_TIMEOUT = (uint8_t)0x01,
    IOP_DELETE = (uint8_t)0x02
} idcop_type_t;

typedef enum {
    CCN_UNKNOWN = (uint8_t)0x00,
    CCN_AB_TIMESYNC = (uint8_t)0x01,
    CDCN_AB_TIMESYNC = (uint8_t)0x02
} cowsession_type_t;

typedef enum {
    NODEKEYS = (uint8_t)0x00
} ipcdata_type_t;

typedef enum {
    IT_READY = (uint8_t)0x00,
    IT_SHUTDOWN = (uint8_t)0x01,
    IT_REKEYING = (uint8_t)0x02,
    IT_AWKSRDY = (uint8_t)0x03,
    IT_SECURE = (uint8_t)0x04,
    IT_TIMEOUT = (uint8_t)0x05,
    IT_READNKEYS = (uint8_t)0x06,
    IT_NKEYSEMPTY = (uint8_t)0x07,
    IT_APPNDNKEYS = (uint8_t)0x08,
    IT_APPNDNKEYS_SUCCESS = (uint8_t)0x09,
    IT_APPNDNKEYS_FAILURE = (uint8_t)0x0a,
    IT_READERA = (uint8_t)0x0b,
    IT_ERAEMPTY = (uint8_t)0x0c,
    IT_APPNDERA = (uint8_t)0x0d,
    IT_APPNDERA_SUCCESS = (uint8_t)0x0e,
    IT_APPNDERA_FAILURE = (uint8_t)0x0f,

    IT_WAKEUP = (uint8_t)0xff
} info_type_t;

typedef enum {
    OIT_DISCONNECT = (uint8_t)0x00,
    OIT_NOSPACE = (uint8_t)0xf1
} orilink_info_type_t;

typedef enum {
    CONNECTED = (uint8_t)0x00,
    CANNOTCONNECT = (uint8_t)0x01,
    DISCONNECTED = (uint8_t)0x02
} connection_type_t;

typedef enum {
    MLKEM1024 = (uint8_t)0x00,
    FALCONPADDED512 = (uint8_t)0x01,
    MLDSA87 = (uint8_t)0x02,
} pqc_algo_type_t;

typedef struct {
    size_t r_size_t;
    status_t status;
} size_t_status_t;

typedef struct {
    ssize_t r_ssize_t;
    status_t status;
} ssize_t_status_t;

typedef struct {
    uint32_t r_uint32_t;
    status_t status;
} uint32_t_status_t;

typedef struct {
    int r_int;
    status_t status;
} int_status_t;

typedef struct {
    uint64_t r_uint64_t;
    status_t status;
} uint64_t_status_t;

typedef struct {
    size_t len;
    uint8_t *data;
    status_t status;
} p8zs_t;

typedef struct {
    uint8_t read_step;
    uint8_t *buffer_in;
    ssize_t in_size_tb;
    ssize_t in_size_c;
    uint8_t *buffer_out;
    ssize_t out_size_tb;
    ssize_t out_size_c;
} et_buffer_t;

typedef enum {
    EIT_FD = (uint8_t)0x00,
    EIT_USER = (uint8_t)0x01,
    EIT_TIMER = (uint8_t)0x02
} event_type_t;

typedef struct {
    int event_id;
    event_type_t event_type;
    et_buffer_t *buffer;
} et_buffered_event_id_t;

typedef struct {
    bool failure;
    bool partial;
    event_type_t event_type;
    status_t status;
} et_result_t;

#endif
