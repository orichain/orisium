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

static inline status_t worker_load_genesis_ab_queue(worker_context_t *worker_ctx) {
    if (worker_ctx->orilink_ab_queue_head) return SUCCESS;

    const uint8_t *const ab_ips[] = {ip_ab0, ip_ab1};
    const size_t ab_count = sizeof(ab_ips) / sizeof(ab_ips[0]);
    struct sockaddr_in6 remote_addr = {
        .sin6_family = AF_INET6,
        .sin6_port = htons(ORILINK_AB_PORT),
    };
#if !defined(__linux__)
    remote_addr.sin6_len = sizeof(remote_addr);
#endif
    orilink_ab_queue_t *head = NULL;
    orilink_ab_queue_t *tail = NULL;
    for (size_t i = 0; i < ab_count; i++) {
        memcpy(&remote_addr.sin6_addr, ab_ips[i], IPV6_ADDRESS_LEN);
        if (orilink_add_tail_ab_queue(
                    worker_ctx->label, &worker_ctx->oritlsf_pool, &remote_addr, &head, &tail) != SUCCESS) {
            orilink_cleanup_ab_queue(&worker_ctx->oritlsf_pool, &head, &tail);
            return FAILURE;
        }
    }
    worker_ctx->orilink_ab_queue_head = head;
    worker_ctx->orilink_ab_queue_tail = tail;
    LOG_INFO("%sAB queue loaded: %zu endpoints.", worker_ctx->label, ab_count);
    return SUCCESS;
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
                                {
                                    uint8_t genesis_payload[sizeof(pksgn_irjen) + sizeof(pkkem_irjen) + sizeof(pksgn_presiden0) + sizeof(pkkem_presiden0) + sizeof(pksgn_ab0) + sizeof(ip_ab0) + sizeof(pksgn_ab1) + sizeof(ip_ab1)];
                                    size_t genesis_off = 0;
                                    memcpy(genesis_payload + genesis_off, pksgn_irjen, sizeof(pksgn_irjen)); genesis_off += sizeof(pksgn_irjen);
                                    memcpy(genesis_payload + genesis_off, pkkem_irjen, sizeof(pkkem_irjen)); genesis_off += sizeof(pkkem_irjen);
                                    memcpy(genesis_payload + genesis_off, pksgn_presiden0, sizeof(pksgn_presiden0)); genesis_off += sizeof(pksgn_presiden0);
                                    memcpy(genesis_payload + genesis_off, pkkem_presiden0, sizeof(pkkem_presiden0)); genesis_off += sizeof(pkkem_presiden0);
                                    memcpy(genesis_payload + genesis_off, pksgn_ab0, sizeof(pksgn_ab0)); genesis_off += sizeof(pksgn_ab0);
                                    memcpy(genesis_payload + genesis_off, ip_ab0, sizeof(ip_ab0)); genesis_off += sizeof(ip_ab0);
                                    memcpy(genesis_payload + genesis_off, pksgn_ab1, sizeof(pksgn_ab1)); genesis_off += sizeof(pksgn_ab1);
                                    memcpy(genesis_payload + genesis_off, ip_ab1, sizeof(ip_ab1)); genesis_off += sizeof(ip_ab1);
                                    if (SIGN_VERIFY_SIGNATURE(genesis_signature_irjen, sizeof(genesis_signature_irjen), genesis_payload, genesis_off, pksgn_irjen) != 0) {
                                        LOG_ERROR("%sGenesis signature verification failed.", worker_ctx->label);
                                        memset(keys->sgn_privatekey, 0, SIGN_PRIVATEKEY_BYTES);
                                        memset(keys->kem_privatekey, 0, KEM_PRIVATEKEY_BYTES);
                                        oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&keys);
                                        worker_ctx->shutdown_requested = 1;
                                        CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                                        return FAILURE;
                                    }
                                    LOG_INFO("%sGenesis signature verified.", worker_ctx->label);
                                }
                                worker_ctx->jabatan = NOBODY;
                                if (memcmp(keys->sgn_publickey, pksgn_irjen, sizeof(pksgn_irjen)) == 0 &&
                                    memcmp(keys->kem_publickey, pkkem_irjen, sizeof(pkkem_irjen)) == 0) {
                                    worker_ctx->jabatan = IRJEN;
                                } else if (memcmp(keys->sgn_publickey, pksgn_presiden0, sizeof(pksgn_presiden0)) == 0 &&
                                    memcmp(keys->kem_publickey, pkkem_presiden0, sizeof(pkkem_presiden0)) == 0) {
                                    worker_ctx->jabatan = PRESIDEN;
                                } else if (memcmp(keys->sgn_publickey, pksgn_ab0, sizeof(pksgn_ab0)) == 0) {
                                    worker_ctx->jabatan = AB;
                                } else if (memcmp(keys->sgn_publickey, pksgn_ab1, sizeof(pksgn_ab1)) == 0) {
                                    worker_ctx->jabatan = AB;
                                }
                                memset(keys->sgn_privatekey, 0, SIGN_PRIVATEKEY_BYTES);
                                memset(keys->kem_privatekey, 0, KEM_PRIVATEKEY_BYTES);
                                oritlsf_free(&worker_ctx->oritlsf_pool, (void **)&keys);
                                LOG_INFO("%sHardcoded identity read: %s (%d).", worker_ctx->label,
                                         worker_ctx->jabatan == IRJEN ? "IRJEN" : worker_ctx->jabatan == PRESIDEN ? "PRESIDEN" : worker_ctx->jabatan == AB ? "AB" : "NOBODY",
                                         (int)worker_ctx->jabatan);
                                if (worker_load_genesis_ab_queue(worker_ctx) != SUCCESS) {
                                    worker_ctx->shutdown_requested = 1;
                                    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                                    return FAILURE;
                                }
                                status_t broadcast_status = SUCCESS;
                                for (uint8_t dst_index = 0; dst_index < MAX_SIO_WORKERS; dst_index++) {
                                    if (worker_master_worker_info_jabatan(worker_ctx, SIO, dst_index, worker_ctx->jabatan) != SUCCESS) broadcast_status = FAILURE;
                                }
                                for (uint8_t dst_index = 0; dst_index < MAX_LOGIC_WORKERS; dst_index++) {
                                    if (dst_index != *worker_ctx->index &&
                                        worker_master_worker_info_jabatan(worker_ctx, LOGIC, dst_index, worker_ctx->jabatan) != SUCCESS) broadcast_status = FAILURE;
                                }
                                for (uint8_t dst_index = 0; dst_index < MAX_COW_WORKERS; dst_index++) {
                                    if (worker_master_worker_info_jabatan(worker_ctx, COW, dst_index, worker_ctx->jabatan) != SUCCESS) broadcast_status = FAILURE;
                                }
                                for (uint8_t dst_index = 0; dst_index < MAX_DBR_WORKERS; dst_index++) {
                                    if (worker_master_worker_info_jabatan(worker_ctx, DBR, dst_index, worker_ctx->jabatan) != SUCCESS) broadcast_status = FAILURE;
                                }
                                for (uint8_t dst_index = 0; dst_index < MAX_DBW_WORKERS; dst_index++) {
                                    if (worker_master_worker_info_jabatan(worker_ctx, DBW, dst_index, worker_ctx->jabatan) != SUCCESS) broadcast_status = FAILURE;
                                }
                                if (worker_master_info_jabatan(worker_ctx, 0xff, worker_ctx->jabatan) != SUCCESS) broadcast_status = FAILURE;
                                if (broadcast_status != SUCCESS) {
                                    LOG_ERROR("%sWorker error. Initiating graceful shutdown...", worker_ctx->label);
                                    worker_ctx->shutdown_requested = 1;
                                    CLOSE_IPC_PROTOCOL(&worker_ctx->oritlsf_pool, &received_protocol);
                                    return FAILURE;
                                }
                                LOG_INFO("%sJobdesk Start.", worker_ctx->label);
                                if (worker_master_jabatan_jobdesk(worker_ctx, LOGIC, 0xff, 0x00) != SUCCESS) {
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
