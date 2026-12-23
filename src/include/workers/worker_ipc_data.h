#ifndef WORKERS_WORKER_IPC_DATA_H
#define WORKERS_WORKER_IPC_DATA_H

#include "ipc.h"
#include "genesis.h"
#include "node.h"
#include "orilink/ab_queue.h"
#include "types.h"
#include "workers/master_ipc_cmds.h"
#include "workers/workers.h"
#include <arpa/inet.h>

typedef struct {
    const uint8_t (*signing_public_key)[SIGN_PUBLICKEY_BYTES];
    const uint8_t (*ip_address)[IPV6_ADDRESS_LEN];
} genesis_ab_entry_t;

/* Keep these key and address pairs in the order signed by IRJEN. */
static const genesis_ab_entry_t genesis_ab_entries[] = {
    { &pksgn_ab0, &ip_ab0 },
    { &pksgn_ab1, &ip_ab1 },
};
enum { GENESIS_AB_COUNT = sizeof(genesis_ab_entries) / sizeof(genesis_ab_entries[0]) };

static inline bool worker_verify_genesis_signature(void) {
    uint8_t payload[sizeof(pksgn_irjen) + sizeof(pkkem_irjen) +
                    sizeof(pksgn_presiden0) + sizeof(pkkem_presiden0) +
                    GENESIS_AB_COUNT * (SIGN_PUBLICKEY_BYTES + IPV6_ADDRESS_LEN)];
    size_t payload_offset = 0;
    memcpy(payload + payload_offset, pksgn_irjen, sizeof(pksgn_irjen));
    payload_offset += sizeof(pksgn_irjen);
    memcpy(payload + payload_offset, pkkem_irjen, sizeof(pkkem_irjen));
    payload_offset += sizeof(pkkem_irjen);
    memcpy(payload + payload_offset, pksgn_presiden0, sizeof(pksgn_presiden0));
    payload_offset += sizeof(pksgn_presiden0);
    memcpy(payload + payload_offset, pkkem_presiden0, sizeof(pkkem_presiden0));
    payload_offset += sizeof(pkkem_presiden0);
    for (size_t i = 0; i < GENESIS_AB_COUNT; i++) {
        const genesis_ab_entry_t *entry = &genesis_ab_entries[i];
        memcpy(payload + payload_offset, *entry->signing_public_key, sizeof(*entry->signing_public_key));
        payload_offset += sizeof(*entry->signing_public_key);
        memcpy(payload + payload_offset, *entry->ip_address, sizeof(*entry->ip_address));
        payload_offset += sizeof(*entry->ip_address);
    }
    return SIGN_VERIFY_SIGNATURE(genesis_signature_irjen, sizeof(genesis_signature_irjen),
            payload, payload_offset, pksgn_irjen) == 0;
}


static inline status_t handle_worker_workers_ipc_data(worker_context_t *worker_ctx, ipc_raw_protocol_t_status_t *ircvdi) {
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
    ipc_worker_worker_data_t *idatai = received_protocol->payload.ipc_worker_worker_data;
    switch (*worker_ctx->wot) {
        case LOGIC: {
                        switch (idatai->datatype) {
                            case NODEKEYS: {
                                if (idatai->len != NODEKEYS_KEYS_DATA_SIZE) {
                                    LOG_ERROR("%sNodekeys data len %u tidak valid.", worker_ctx->label, idatai->len);
                                    worker_ctx->shutdown_requested = 1;
                                    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                                    return FAILURE;
                                }
                                nodekeys_t *keys = (nodekeys_t *)oritlsf_calloc(__FILE__, __LINE__, &worker_ctx->oritlsf_pool, 1, sizeof(nodekeys_t));
                                if (!keys) {
                                    LOG_ERROR("%sFailed to allocate nodekeys_t. %s", worker_ctx->label, strerror(errno));
                                    worker_ctx->shutdown_requested = 1;
                                    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                                    return FAILURE;
                                }
                                uint8_t zero_key[NODEKEYS_KEYS_KEY_SIZE];
                                memset(zero_key, 0, sizeof(zero_key));
                                if (nodekeys_deserialize(worker_ctx->label, zero_key, sizeof(zero_key), idatai->data, idatai->len, keys) != SUCCESS) {
                                    LOG_ERROR("%sFailed to deserialize nodekeys data from %s %d.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index);
                                    oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&keys);
                                    worker_ctx->shutdown_requested = 1;
                                    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                                    return FAILURE;
                                }
                                LOG_INFO("%sNodekeys received from %s %d.", worker_ctx->label, get_worker_name(idatai->src_wot), idatai->src_index);
                                if (!worker_verify_genesis_signature()) {
                                    LOG_ERROR("%sGenesis signature verification failed.", worker_ctx->label);
                                    memset(keys->sgn_privatekey, 0, SIGN_PRIVATEKEY_BYTES);
                                    memset(keys->kem_privatekey, 0, KEM_PRIVATEKEY_BYTES);
                                    oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&keys);
                                    worker_ctx->shutdown_requested = 1;
                                    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                                    return FAILURE;
                                }
                                LOG_INFO("%sGenesis signature verified.", worker_ctx->label);
                                worker_ctx->jabatan = NOBODY;
                                if (memcmp(keys->sgn_publickey, pksgn_irjen, sizeof(pksgn_irjen)) == 0 &&
                                    memcmp(keys->kem_publickey, pkkem_irjen, sizeof(pkkem_irjen)) == 0) {
                                    worker_ctx->jabatan = IRJEN;
                                } else if (memcmp(keys->sgn_publickey, pksgn_presiden0, sizeof(pksgn_presiden0)) == 0 &&
                                    memcmp(keys->kem_publickey, pkkem_presiden0, sizeof(pkkem_presiden0)) == 0) {
                                    worker_ctx->jabatan = PRESIDEN;
                                } else {
                                    for (size_t i = 0; i < GENESIS_AB_COUNT; i++) {
                                        if (memcmp(keys->sgn_publickey, *genesis_ab_entries[i].signing_public_key,
                                                    SIGN_PUBLICKEY_BYTES) == 0) {
                                            worker_ctx->jabatan = AB;
                                            break;
                                        }
                                    }
                                }
                                memset(keys->sgn_privatekey, 0, SIGN_PRIVATEKEY_BYTES);
                                memset(keys->kem_privatekey, 0, KEM_PRIVATEKEY_BYTES);
                                oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&keys);
                                LOG_INFO("%sHardcoded identity read: %s (%d).", worker_ctx->label,
                                         worker_ctx->jabatan == IRJEN ? "IRJEN" : worker_ctx->jabatan == PRESIDEN ? "PRESIDEN" : worker_ctx->jabatan == AB ? "AB" : "NOBODY",
                                         (int)worker_ctx->jabatan);
                                const bool had_ab_queue = (worker_ctx->orilink_ab_queue_head != NULL);
                                if (worker_ctx->jabatan != AB && !worker_ctx->orilink_ab_queue_head) {
                                    struct sockaddr_in6 remote_addr = {
                                        .sin6_family = AF_INET6,
                                        .sin6_port = htons(ORILINK_AB_PORT),
                                    };
#if !defined(__linux__)
                                    remote_addr.sin6_len = sizeof(remote_addr);
#endif
                                    orilink_ab_queue_t *loaded_head = NULL;
                                    orilink_ab_queue_t *loaded_tail = NULL;
                                    bool genesis_loaded = true;
                                    for (size_t i = 0; i < GENESIS_AB_COUNT; i++) {
                                        memcpy(&remote_addr.sin6_addr, *genesis_ab_entries[i].ip_address, IPV6_ADDRESS_LEN);
                                        if (orilink_add_tail_ab_queue(
                                                    worker_ctx->label, &worker_ctx->oritlsf_pool, &remote_addr, &loaded_head, &loaded_tail) != SUCCESS) {
                                            orilink_cleanup_ab_queue(&worker_ctx->oritlsf_pool, &loaded_head, &loaded_tail);
                                            genesis_loaded = false;
                                            break;
                                        }
                                    }
                                    if (!genesis_loaded) {
                                        worker_ctx->shutdown_requested = 1;
                                        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                                        return FAILURE;
                                    }
                                    worker_ctx->orilink_ab_queue_head = loaded_head;
                                    worker_ctx->orilink_ab_queue_tail = loaded_tail;
                                    LOG_INFO("%sAB queue loaded: %zu endpoints.", worker_ctx->label, (size_t)GENESIS_AB_COUNT);
                                }
                                status_t broadcast_status = SUCCESS;
                                for (uint8_t dst_index = 0; dst_index < MAX_SIO_WORKERS; dst_index++) {
                                    if (worker_master_worker_info_jabatan(worker_ctx, SIO, dst_index, 0xff, 0xff, worker_ctx->jabatan) != SUCCESS) {
                                        broadcast_status = FAILURE;
                                    }
                                }
                                for (uint8_t dst_index = 0; dst_index < MAX_LOGIC_WORKERS; dst_index++) {
                                    if (dst_index != *worker_ctx->index &&
                                        worker_master_worker_info_jabatan(worker_ctx, LOGIC, dst_index, 0xff, 0xff, worker_ctx->jabatan) != SUCCESS) {
                                        broadcast_status = FAILURE;
                                    }
                                }
                                for (uint8_t dst_index = 0; dst_index < MAX_COW_WORKERS; dst_index++) {
                                    if (worker_master_worker_info_jabatan(worker_ctx, COW, dst_index, 0xff, 0xff, worker_ctx->jabatan) != SUCCESS) {
                                        broadcast_status = FAILURE;
                                    }
                                }
                                for (uint8_t dst_index = 0; dst_index < MAX_DBR_WORKERS; dst_index++) {
                                    if (worker_master_worker_info_jabatan(worker_ctx, DBR, dst_index, 0xff, 0xff, worker_ctx->jabatan) != SUCCESS) {
                                        broadcast_status = FAILURE;
                                    }
                                }
                                for (uint8_t dst_index = 0; dst_index < MAX_DBW_WORKERS; dst_index++) {
                                    if (worker_master_worker_info_jabatan(worker_ctx, DBW, dst_index, 0xff, 0xff, worker_ctx->jabatan) != SUCCESS) {
                                        broadcast_status = FAILURE;
                                    }
                                }
                                if (worker_master_info_jabatan(worker_ctx, 0xff, worker_ctx->jabatan) != SUCCESS) {
                                    broadcast_status = FAILURE;
                                }
                                if (broadcast_status == SUCCESS && !had_ab_queue && worker_ctx->orilink_ab_queue_head) {
                                    for (const orilink_ab_queue_t *entry = worker_ctx->orilink_ab_queue_head; entry; entry = entry->next) {
                                        for (uint8_t dst_index = 0; dst_index < MAX_LOGIC_WORKERS; dst_index++) {
                                            if (dst_index == *worker_ctx->index) {
                                                continue;
                                            }
                                            if (worker_master_logic_logic_listab(
                                                worker_ctx,
                                                0xff,
                                                LOGIC,
                                                dst_index,
                                                0xff,
                                                LOP_ADD,
                                                entry->id_connection,
                                                &entry->remote_addr,
                                                entry->metrics->try_count,
                                                entry->metrics->rtt
                                            ) != SUCCESS)
                                            {
                                                broadcast_status = FAILURE;
                                            }
                                        }
                                        if (broadcast_status != SUCCESS) {
                                            break;
                                        }
                                    }
                                }
                                if (broadcast_status != SUCCESS) {
                                    LOG_ERROR("%sWorker error. Initiating graceful shutdown...", worker_ctx->label);
                                    worker_ctx->shutdown_requested = 1;
                                    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                                    return FAILURE;
                                }
                                if (!had_ab_queue && worker_ctx->orilink_ab_queue_head) {
                                    for (const orilink_ab_queue_t *entry = worker_ctx->orilink_ab_queue_head; entry; entry = entry->next) {
                                        if (worker_master_logic_master_listab(
                                            worker_ctx,
                                            0xff,
                                            LOP_ADD,
                                            entry->id_connection,
                                            &entry->remote_addr,
                                            entry->metrics->try_count,
                                            entry->metrics->rtt
                                        ) != SUCCESS) {
                                            LOG_ERROR("%sFailed to send LISTAB snapshot to master.", worker_ctx->label);
                                        }
                                    }
                                }
                                LOG_INFO("%sJobdesk Start.", worker_ctx->label);
                                if (worker_master_jabatan_jobdesk(worker_ctx, LOGIC, 0xff, 0xff, 0xff, 0x00) != SUCCESS) {
                                    LOG_ERROR("%sWorker error. Initiating graceful shutdown...", worker_ctx->label);
                                    worker_ctx->shutdown_requested = 1;
                                    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                                    return FAILURE;
                                }
                                break;
                            }
                            default: {
                                LOG_ERROR("%sTipe data %d tidak valid.", worker_ctx->label, (int)idatai->datatype);
                                worker_ctx->shutdown_requested = 1;
                                CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                                return FAILURE;
                            }
                        }
                        break;
                    }
        default:
                        LOG_ERROR("%sUnknown Worker Data Receiver %s. Ignoring.", worker_ctx->label, get_worker_name(*worker_ctx->wot));
                        break;
    }
    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
    return SUCCESS;
}

#endif
