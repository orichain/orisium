#include "master/master.h"
#include <limits.h>
#include <float.h>
#include <stdint.h>

uint8_t select_best_worker(const char *label, master_context_t *master_ctx, worker_type_t wot) {
    const char *worker_name = get_worker_name(wot);
    uint8_t selected_worker_idx = 0xff;
    long double min_avg_task_time = LDBL_MAX;
    uint64_t min_longest_task_time = ULLONG_MAX;

    uint8_t temp_best_idx_t1 = 0xff;
    if (wot == SIO) {
        for (uint8_t i = 0; i < MAX_SIO_WORKERS; ++i) {
            master_worker_session_t *session = get_master_worker_session(master_ctx, SIO, i);
            if (session == NULL) {
                return 0xff;
            }
            if (session->task_count < MAX_CONNECTION_PER_SIO_WORKER) {
                if (session->isactive && session->ishealthy) {
                    if (session->avgtt->value_prediction < min_avg_task_time) {
                        min_avg_task_time = session->avgtt->value_prediction;
                        temp_best_idx_t1 = i;
                    }
                }
            }
        }
    } else if (wot == LOGIC) {
        for (uint8_t i = 0; i < MAX_LOGIC_WORKERS; ++i) {
            master_worker_session_t *session = get_master_worker_session(master_ctx, LOGIC, i);
            if (session == NULL) {
                return 0xff;
            }
            if (session->isactive && session->ishealthy) {
                if (session->avgtt->value_prediction < min_avg_task_time) {
                    min_avg_task_time = session->avgtt->value_prediction;
                    temp_best_idx_t1 = i;
                }
            }
        }
    } else if (wot == COW) {
        for (uint8_t i = 0; i < MAX_COW_WORKERS; ++i) {
            master_worker_session_t *session = get_master_worker_session(master_ctx, COW, i);
            if (session == NULL) {
                return 0xff;
            }
            if (session->task_count < MAX_CONNECTION_PER_COW_WORKER) {
                if (session->isactive && session->ishealthy) {
                    if (session->avgtt->value_prediction < min_avg_task_time) {
                        min_avg_task_time = session->avgtt->value_prediction;
                        temp_best_idx_t1 = i;
                    }
                }
            }
        }
    } else if (wot == DBR) {
        for (uint8_t i = 0; i < MAX_DBR_WORKERS; ++i) {
            master_worker_session_t *session = get_master_worker_session(master_ctx, DBR, i);
            if (session == NULL) {
                return 0xff;
            }
            if (session->isactive && session->ishealthy) {
                if (session->avgtt->value_prediction < min_avg_task_time) {
                    min_avg_task_time = session->avgtt->value_prediction;
                    temp_best_idx_t1 = i;
                }
            }
        }
    } else if (wot == DBW) {
        for (uint8_t i = 0; i < MAX_DBW_WORKERS; ++i) {
            master_worker_session_t *session = get_master_worker_session(master_ctx, DBW, i);
            if (session == NULL) {
                return 0xff;
            }
            if (session->isactive && session->ishealthy) {
                if (session->avgtt->value_prediction < min_avg_task_time) {
                    min_avg_task_time = session->avgtt->value_prediction;
                    temp_best_idx_t1 = i;
                }
            }
        }
    }
    if (temp_best_idx_t1 != 0xff) {
        if (min_avg_task_time > 0.0L) {
            selected_worker_idx = temp_best_idx_t1;
            LOG_DEBUG("%sSelecting %s worker %d based on lowest Avg Task Time: %Lf",
                    label, worker_name, selected_worker_idx, min_avg_task_time);
            return selected_worker_idx;
        }
        LOG_DEBUG("%sAll not-full %s workers have 0 Avg Task Time. Falling back to Longest Task Time / Round Robin.", label, worker_name);
    } else {
        LOG_DEBUG("%sNo not-full %s workers found for Avg Task Time check. All might be full. Falling back.", label, worker_name);
    }
    uint8_t temp_best_idx_t2 = 0xff;
    if (wot == SIO) {
        for (uint8_t i = 0; i < MAX_SIO_WORKERS; ++i) {
            master_worker_session_t *session = get_master_worker_session(master_ctx, SIO, i);
            if (session == NULL) {
                return 0xff;
            }
            if (session->task_count < MAX_CONNECTION_PER_SIO_WORKER) {
                if (session->isactive && session->ishealthy) {
                    if (session->metrics-> longest_task_time < min_longest_task_time) {
                        min_longest_task_time = session->metrics-> longest_task_time;
                        temp_best_idx_t2 = i;
                    }
                }
            }
        }
    } else if (wot == LOGIC) {
        for (uint8_t i = 0; i < MAX_LOGIC_WORKERS; ++i) {
            master_worker_session_t *session = get_master_worker_session(master_ctx, LOGIC, i);
            if (session == NULL) {
                return 0xff;
            }
            if (session->isactive && session->ishealthy) {
                if (session->metrics-> longest_task_time < min_longest_task_time) {
                    min_longest_task_time = session->metrics-> longest_task_time;
                    temp_best_idx_t2 = i;
                }
            }
        }
    } else if (wot == COW) {
        for (uint8_t i = 0; i < MAX_COW_WORKERS; ++i) {
            master_worker_session_t *session = get_master_worker_session(master_ctx, COW, i);
            if (session == NULL) {
                return 0xff;
            }
            if (session->task_count < MAX_CONNECTION_PER_COW_WORKER) {
                if (session->isactive && session->ishealthy) {
                    if (session->metrics-> longest_task_time < min_longest_task_time) {
                        min_longest_task_time = session->metrics-> longest_task_time;
                        temp_best_idx_t2 = i;
                    }
                }
            }
        }
    } else if (wot == DBR) {
        for (uint8_t i = 0; i < MAX_DBR_WORKERS; ++i) {
            master_worker_session_t *session = get_master_worker_session(master_ctx, DBR, i);
            if (session == NULL) {
                return 0xff;
            }
            if (session->isactive && session->ishealthy) {
                if (session->metrics-> longest_task_time < min_longest_task_time) {
                    min_longest_task_time = session->metrics-> longest_task_time;
                    temp_best_idx_t2 = i;
                }
            }
        }
    } else if (wot == DBW) {
        for (uint8_t i = 0; i < MAX_DBW_WORKERS; ++i) {
            master_worker_session_t *session = get_master_worker_session(master_ctx, DBW, i);
            if (session == NULL) {
                return 0xff;
            }
            if (session->isactive && session->ishealthy) {
                if (session->metrics-> longest_task_time < min_longest_task_time) {
                    min_longest_task_time = session->metrics-> longest_task_time;
                    temp_best_idx_t2 = i;
                }
            }
        }
    }
    if (temp_best_idx_t2 != 0xff) {
        if (min_longest_task_time > 0ULL) {
            selected_worker_idx = temp_best_idx_t2;
            LOG_DEBUG("%sSelecting %s worker %d based on lowest Longest Task Time: %llu",
                    label, worker_name, selected_worker_idx, (unsigned long long)min_longest_task_time);
            return selected_worker_idx;
        }
        LOG_DEBUG("%sAll not-full %s workers have 0 Longest Task Time. Falling back to Round Robin.", label, worker_name);
    } else {
        LOG_DEBUG("%sNo not-full %s workers found for Longest Task Time check. All might be full. Falling back to Round Robin.", label, worker_name);
    }
    uint8_t temp_best_idx_t3 = 0xff;
    if (wot == SIO) {
        uint8_t start_rr_check_idx = master_ctx->last_sio_rr_idx;
        for (uint8_t i = 0; i < MAX_SIO_WORKERS; ++i) {
            master_worker_session_t *session = get_master_worker_session(master_ctx, SIO, i);
            if (session == NULL) {
                return 0xff;
            }
            uint8_t current_rr_idx = (start_rr_check_idx + i) % MAX_SIO_WORKERS;
            if (master_ctx->sio_session[current_rr_idx].task_count < MAX_CONNECTION_PER_SIO_WORKER) {
                if (master_ctx->sio_session[current_rr_idx].isactive && master_ctx->sio_session[current_rr_idx].ishealthy) {
                    temp_best_idx_t3 = current_rr_idx;
                    master_ctx->last_sio_rr_idx = (current_rr_idx + 1) % MAX_SIO_WORKERS;
                    break;
                }
            }
        }
    } else if (wot == LOGIC) {
        uint8_t start_rr_check_idx = master_ctx->last_logic_rr_idx;
        for (uint8_t i = 0; i < MAX_LOGIC_WORKERS; ++i) {
            master_worker_session_t *session = get_master_worker_session(master_ctx, LOGIC, i);
            if (session == NULL) {
                return 0xff;
            }
            uint8_t current_rr_idx = (start_rr_check_idx + i) % MAX_LOGIC_WORKERS;
            if (master_ctx->logic_session[current_rr_idx].isactive && master_ctx->logic_session[current_rr_idx].ishealthy) {
                temp_best_idx_t3 = current_rr_idx;
                master_ctx->last_logic_rr_idx = (current_rr_idx + 1) % MAX_LOGIC_WORKERS;
                break;
            }
        }
    } else if (wot == COW) {
        uint8_t start_rr_check_idx = master_ctx->last_cow_rr_idx;
        for (uint8_t i = 0; i < MAX_COW_WORKERS; ++i) {
            master_worker_session_t *session = get_master_worker_session(master_ctx, COW, i);
            if (session == NULL) {
                return 0xff;
            }
            uint8_t current_rr_idx = (start_rr_check_idx + i) % MAX_COW_WORKERS;
            if (master_ctx->cow_session[current_rr_idx].task_count < MAX_CONNECTION_PER_COW_WORKER) {
                if (master_ctx->cow_session[current_rr_idx].isactive && master_ctx->cow_session[current_rr_idx].ishealthy) {
                    temp_best_idx_t3 = current_rr_idx;
                    master_ctx->last_cow_rr_idx = (current_rr_idx + 1) % MAX_COW_WORKERS;
                    break;
                }
            }
        }
    } else if (wot == DBR) {
        uint8_t start_rr_check_idx = master_ctx->last_dbr_rr_idx;
        for (uint8_t i = 0; i < MAX_DBR_WORKERS; ++i) {
            master_worker_session_t *session = get_master_worker_session(master_ctx, DBR, i);
            if (session == NULL) {
                return 0xff;
            }
            uint8_t current_rr_idx = (start_rr_check_idx + i) % MAX_DBR_WORKERS;
            if (master_ctx->dbr_session[current_rr_idx].isactive && master_ctx->dbr_session[current_rr_idx].ishealthy) {
                temp_best_idx_t3 = current_rr_idx;
                master_ctx->last_dbr_rr_idx = (current_rr_idx + 1) % MAX_DBR_WORKERS;
                break;
            }
        }
    } else if (wot == DBW) {
        uint8_t start_rr_check_idx = master_ctx->last_dbw_rr_idx;
        for (uint8_t i = 0; i < MAX_DBW_WORKERS; ++i) {
            master_worker_session_t *session = get_master_worker_session(master_ctx, DBW, i);
            if (session == NULL) {
                return 0xff;
            }
            uint8_t current_rr_idx = (start_rr_check_idx + i) % MAX_DBW_WORKERS;
            if (master_ctx->dbw_session[current_rr_idx].isactive && master_ctx->dbw_session[current_rr_idx].ishealthy) {
                temp_best_idx_t3 = current_rr_idx;
                master_ctx->last_dbw_rr_idx = (current_rr_idx + 1) % MAX_DBW_WORKERS;
                break;
            }
        }
    }
    if (temp_best_idx_t3 != 0xff) {
        selected_worker_idx = temp_best_idx_t3;
        LOG_DEBUG("%sSelecting %s worker %d using Round Robin (fallback).", label, worker_name, selected_worker_idx);
        return selected_worker_idx;
    } else {
        LOG_ERROR("%sNo %s worker available (all might be full/unhealthy/nonactive).", label, worker_name);
        return 0xff;
    }
}
