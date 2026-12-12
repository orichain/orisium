#include "master/master.h"
#include "async.h"
#include "database.h"
#include "lmdb.h"
#include "master/master_timer.h"
#include "master/worker_ipc_cmds.h"
#include "oritlsf.h"
#include "types.h"
#include <signal.h>

volatile sig_atomic_t shutdown_requested = 0;
et_buffered_event_id_t *shutdown_event_fd = NULL;
oritlsf_pool_t *oritlsf_pool = NULL;
async_type_t *master_async = NULL;
//======================================================================
MDB_env *g_nodekeys_env = NULL;
MDB_dbi g_nodekeys_keys = 0;
MDB_env *g_dataab_env = NULL;
MDB_dbi g_dataab_metrics = 0;
MDB_env *g_database_env = NULL;
MDB_dbi g_database_pkhash = 0;
MDB_dbi g_database_era = 0;
//======================================================================

void sigint_handler(int signum) {
    shutdown_requested = 1ULL;
    if (shutdown_event_fd && shutdown_event_fd->event_id != -1) {
        et_result_t wetr = async_write_event(oritlsf_pool, master_async, shutdown_event_fd, false);
        if (!wetr.failure) {
            if (!wetr.partial) {
                oritlsf_free(oritlsf_pool, (void **)&shutdown_event_fd->buffer->buffer_out);
                shutdown_event_fd->buffer->out_size_tb = 0;
                shutdown_event_fd->buffer->out_size_c = 0;
            }
        }
    }
}

/* The lifecycle and event loop share the existing master state in this translation unit. */
#include "master/setup.inc"
#include "master/cleanup.inc"
#include "master/event_loop.inc"
