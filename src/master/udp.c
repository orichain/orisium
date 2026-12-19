#include "master/master.h"
#include "master/worker_ipc_cmds.h"
#include "orilink.h"
#include "orilink/protocol.h"
#include "types.h"

status_t handle_master_udp_sock_event(
    const char *label,
    master_context_t *master_ctx,
    struct sockaddr_in6 *remote_addr,
    orilink_raw_protocol_t_status_t *orcvdo
)
{
    char host_str[NI_MAXHOST];
    char port_str[NI_MAXSERV];

    int getname_res = getnameinfo((struct sockaddr *)remote_addr, sizeof(struct sockaddr_in6),
                                  host_str, NI_MAXHOST,
                                  port_str, NI_MAXSERV,
                                  NI_NUMERICHOST | NI_NUMERICSERV
                                  );
    if (getname_res != 0) {
        LOG_ERROR("%sgetnameinfo failed. %s", label, strerror(errno));
        CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
        return FAILURE;
    }
    size_t host_str_len = strlen(host_str);
    if (host_str_len >= INET6_ADDRSTRLEN) {
        LOG_ERROR("%sKoneksi ditolak dari IP %s. IP terlalu panjang.", label, host_str);
        CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
        return FAILURE_IVLDIP;
    }
    char *endptr;
    long port_num = strtol(port_str, &endptr, 10);
    if (*endptr != '\0' || port_num <= 0 || port_num > 65535) {
        LOG_ERROR("%sKoneksi ditolak dari IP %s. PORT di luar rentang (1-65535).", label, host_str);
        CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
        return FAILURE_IVLDPORT;
    }
    orilink_protocol_type_t orilink_protocol = orcvdo->r_orilink_raw_protocol_t->type;
    uint64_t id_connection = orcvdo->r_orilink_raw_protocol_t->id_connection;
    switch (orilink_protocol) {
        case ORILINK_HELLO1: {
            master_sio_c_session_t *c_session = NULL;
            //======================================================================
            // + Security
            //======================================================================
            for(uint16_t i = 0; i < MAX_MASTER_SIO_SESSIONS; ++i) {
                c_session = &master_ctx->sio_c_session[i];
                if(c_session->in_use && c_session->in_secure) {
                    if (sockaddr_equal((const struct sockaddr *)remote_addr, (const struct sockaddr *)&c_session->remote_addr)) {
                        LOG_ERROR("%sConnection From Ip Address %s Port %s Already Exist.", label, host_str, port_str);
                        CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
                        return FAILURE;
                    }
                    if (c_session->id_connection == id_connection) {
                        LOG_ERROR("%sId Connection %llu Already Exist.", label, (unsigned long long)c_session->id_connection);
                        CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
                        return FAILURE;
                    }
                }
            }
            //======================================================================
            uint8_t worker_index = 0xff;
            uint8_t session_index = 0xff;
            uint8_t trycount = orcvdo->r_orilink_raw_protocol_t->trycount;
            bool is_new_connection = (trycount == 0x01);
            if (!is_new_connection) {
                for (uint16_t i = 0; i < MAX_MASTER_SIO_SESSIONS; ++i) {
                    master_sio_c_session_t *candidate = &master_ctx->sio_c_session[i];
                    if (candidate->in_use &&
                        candidate->id_connection == id_connection &&
                        sockaddr_equal((const struct sockaddr *)remote_addr,
                                        (const struct sockaddr *)&candidate->remote_addr)) {
                        worker_index = candidate->sio_index;
                        session_index = (uint8_t)(i % MAX_CONNECTION_PER_SIO_WORKER);
                        break;
                    }
                }
                if (worker_index == 0xff) is_new_connection = true;
            }
            if (is_new_connection) {
                worker_index = select_best_worker(label, master_ctx, SIO);
                if (worker_index == 0xff) {
                    LOG_ERROR("%sFailed to select an SIO worker for new task.", label);
                    CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
                    return FAILURE;
                }
                for(uint8_t i = 0; i < MAX_CONNECTION_PER_SIO_WORKER; ++i) {
                    master_sio_c_session_t *c_session = &master_ctx->sio_c_session[(worker_index * MAX_CONNECTION_PER_SIO_WORKER) + i];
                    if(!c_session->in_use) {
                        c_session->sio_index = worker_index;
                        c_session->in_use = true;
                        session_index = i;
                        break;
                    }
                }
                if (session_index == 0xff) {
                    LOG_ERROR("%sWARNING: No free session slots in sio-%d sessions.", label, worker_index);
                    CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
                    return FAILURE;
                }
                if (new_task_metrics(label, master_ctx, SIO, worker_index) != SUCCESS) {
                    LOG_ERROR("%sFailed to input new task in COW %d metrics.", label, worker_index);
                    CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
                    return FAILURE;
                }
                c_session = &master_ctx->sio_c_session[(worker_index * MAX_CONNECTION_PER_SIO_WORKER) + session_index];
                c_session->id_connection = id_connection;
                memcpy(&c_session->remote_addr, remote_addr, sizeof(struct sockaddr_in6));
            }
            if (master_worker_udp_data(
                label,
                master_ctx,
                SIO,
                worker_index,
                session_index,
                (uint8_t)orilink_protocol,
                trycount,
                remote_addr,
                orcvdo->r_orilink_raw_protocol_t
            ) != SUCCESS
            )
            {
                CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
                return FAILURE;
            }
            CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
            break;
        }
        case ORILINK_HELLO1_ACK:
        case ORILINK_HELLO2:
        case ORILINK_HELLO2_ACK:
        case ORILINK_HELLO3:
        case ORILINK_HELLO3_ACK:
        case ORILINK_HELLO4:
        case ORILINK_HELLO4_ACK:
        case ORILINK_DISCONNECT:
        case ORILINK_DISCONNECT_ACK:
        case ORILINK_HEARTBEAT:
        case ORILINK_HEARTBEAT_ACK:
        case ORILINK_INFO:
        case ORILINK_INFO_ACK: {
            worker_type_t wot = orcvdo->r_orilink_raw_protocol_t->remote_wot;
            uint8_t worker_index = orcvdo->r_orilink_raw_protocol_t->remote_index;
            uint8_t session_index = orcvdo->r_orilink_raw_protocol_t->remote_session_index;
            uint8_t trycount = orcvdo->r_orilink_raw_protocol_t->trycount;
            if (orilink_protocol == ORILINK_DISCONNECT && trycount > (uint8_t)1) {
                if (master_disconnect_ack_reply(label, master_ctx, id_connection, remote_addr) == SUCCESS) {
                    CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
                    break;
                }
            }
            //======================================================================
            // + Security
            //======================================================================
            switch (wot) {
                case SIO: {
                    if (worker_index >= MAX_SIO_WORKERS) {
                        CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
                        return FAILURE;
                    }
                    if (session_index >= MAX_CONNECTION_PER_SIO_WORKER) {
                        CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
                        return FAILURE;
                    }
                    bool not_exist = true;
                    for(uint16_t i = 0; i < MAX_MASTER_SIO_SESSIONS; ++i) {
                        master_sio_c_session_t *c_session = &master_ctx->sio_c_session[i];
                        if(c_session->in_use) {
                            if (
                                sockaddr_equal((const struct sockaddr *)remote_addr, (const struct sockaddr *)&c_session->remote_addr) &&
                                c_session->id_connection == id_connection
                            )
                            {
                                not_exist = false;
                                break;
                            }
                        }
                    }
                    if (not_exist) {
                        LOG_ERROR("%sNo Connection Exist From Ip Address %s Port %s Id Connection %llu.", label, host_str, port_str, (unsigned long long)id_connection);
                        CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
                        return FAILURE;
                    }
                    break;
                }
                case COW: {
                    if (worker_index >= MAX_COW_WORKERS) {
                        CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
                        return FAILURE;
                    }
                    if (session_index >= MAX_CONNECTION_PER_COW_WORKER) {
                        CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
                        return FAILURE;
                    }
                    bool not_exist = true;
                    for(uint16_t i = 0; i < MAX_MASTER_COW_SESSIONS; ++i) {
                        master_cow_c_session_t *c_session = &master_ctx->cow_c_session[i];
                        if(c_session->in_use) {
                            if (
                                sockaddr_equal((const struct sockaddr *)remote_addr, (const struct sockaddr *)&c_session->remote_addr) &&
                                c_session->id_connection == id_connection
                            )
                            {
                                not_exist = false;
                                break;
                            }
                        }
                    }
                    if (not_exist) {
                        LOG_ERROR("%sNo Connection Exist From Ip Address %s Port %s Id Connection %llu.", label, host_str, port_str, (unsigned long long)id_connection);
                        CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
                        return FAILURE;
                    }
                    break;
                }
                default:
                    CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
                    return FAILURE;
            }
            //======================================================================
            if (master_worker_udp_data(
                label,
                master_ctx,
                wot,
                worker_index,
                session_index,
                (uint8_t)orilink_protocol,
                trycount,
                remote_addr,
                orcvdo->r_orilink_raw_protocol_t
            ) != SUCCESS
            )
            {
                CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
                return FAILURE;
            }
            CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
            break;
        }
        default:
            LOG_ERROR("%sUnknown ORILINK protocol type %d from %s:%s. Ignoring.", label, orilink_protocol, host_str, port_str);
            CLOSE_ORILINK_RAW_PROTOCOL(&master_ctx->oritlsf_pool, &orcvdo->r_orilink_raw_protocol_t);
    }
    return SUCCESS;
}

status_t handle_master_ipv4_udp_sock_event(const char *label, master_context_t *master_ctx) {
    struct sockaddr_in remote_addr;
    struct sockaddr_in6 ipv6_remote_addr;

    orilink_raw_protocol_t_status_t orcvdo;
    orcvdo.status = FAILURE;
    do {
        orcvdo = receive_orilink_raw_protocol_packet(
            label,
            &master_ctx->oritlsf_pool,
            &master_ctx->ipv4_udp,
            (struct sockaddr *)&remote_addr,
            sizeof(struct sockaddr_in)
        );
        if (orcvdo.status == FAILURE_EAGNEWBLK) {
            break;
        } else {
            if (orcvdo.status != SUCCESS) {
                return orcvdo.status;
            }
            convert_ipv4_to_v4mapped_v6(&remote_addr, &ipv6_remote_addr);
            orcvdo.status = handle_master_udp_sock_event(label, master_ctx, &ipv6_remote_addr, &orcvdo);
        }
    } while (orcvdo.status == SUCCESS);
    return SUCCESS;
}

status_t handle_master_ipv6_udp_sock_event(const char *label, master_context_t *master_ctx) {
    struct sockaddr_in6 remote_addr;

    orilink_raw_protocol_t_status_t orcvdo;
    orcvdo.status = FAILURE;
    do {
        orcvdo = receive_orilink_raw_protocol_packet(
            label,
            &master_ctx->oritlsf_pool,
            &master_ctx->ipv6_udp,
            (struct sockaddr *)&remote_addr,
            sizeof(struct sockaddr_in6)
        );
        if (orcvdo.status == FAILURE_EAGNEWBLK) {
            break;
        } else {
            if (orcvdo.status != SUCCESS) {
                return orcvdo.status;
            }
            orcvdo.status = handle_master_udp_sock_event(label, master_ctx, &remote_addr, &orcvdo);
        }
    } while (orcvdo.status == SUCCESS);
    return SUCCESS;
}

void master_disconnect_ack_store(const char *label, master_context_t *master_ctx, uint64_t id_connection,
        const struct sockaddr_in6 *remote_addr, const uint8_t *data, uint16_t len) {
    uint64_t_status_t now = get_monotonic_time_ns(label);
    if (now.status != SUCCESS || !data || len == 0) return;
    master_disconnect_ack_entry_t **pp = &master_ctx->disconnect_ack_head;
    uint16_t count = 0;
    while (*pp) {
        master_disconnect_ack_entry_t *e = *pp;
        if (now.r_uint64_t > e->stored_time_ns &&
            now.r_uint64_t - e->stored_time_ns > (uint64_t)MASTER_DISCONNECT_ACK_TTL_NS) {
            *pp = e->next;
            oritlsf_free(&master_ctx->oritlsf_pool, (void **)&e->ack_data);
            oritlsf_free(&master_ctx->oritlsf_pool, (void **)&e);
            continue;
        }
        pp = &e->next;
        count++;
    }
    while (count >= (uint16_t)MASTER_DISCONNECT_ACK_MAX) {
        master_disconnect_ack_entry_t **tail = &master_ctx->disconnect_ack_head;
        while ((*tail)->next) tail = &(*tail)->next;
        master_disconnect_ack_entry_t *e = *tail;
        *tail = NULL;
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&e->ack_data);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&e);
        count--;
    }
    master_disconnect_ack_entry_t *entry = (master_disconnect_ack_entry_t *)oritlsf_calloc(
            __FILE__, __LINE__, &master_ctx->oritlsf_pool, 1, sizeof(*entry));
    if (!entry) return;
    entry->ack_data = (uint8_t *)oritlsf_calloc(__FILE__, __LINE__, &master_ctx->oritlsf_pool, 1, len);
    if (!entry->ack_data) {
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&entry);
        return;
    }
    memcpy(entry->ack_data, data, len);
    entry->ack_len = len;
    entry->id_connection = id_connection;
    entry->remote_addr = *remote_addr;
    entry->stored_time_ns = now.r_uint64_t;
    entry->next = master_ctx->disconnect_ack_head;
    master_ctx->disconnect_ack_head = entry;
    LOG_INFO("%sACK diskonek disimpan untuk Id Connection %llu.", label, (unsigned long long)id_connection);
}

status_t master_disconnect_ack_reply(const char *label, master_context_t *master_ctx,
        uint64_t id_connection, const struct sockaddr_in6 *remote_addr) {
    uint64_t_status_t now = get_monotonic_time_ns(label);
    if (now.status != SUCCESS) {
        return FAILURE;
    }
    master_disconnect_ack_entry_t **pp = &master_ctx->disconnect_ack_head;
    while (*pp) {
        master_disconnect_ack_entry_t *e = *pp;
        if (now.r_uint64_t > e->stored_time_ns &&
            now.r_uint64_t - e->stored_time_ns > (uint64_t)MASTER_DISCONNECT_ACK_TTL_NS) {
            *pp = e->next;
            oritlsf_free(&master_ctx->oritlsf_pool, (void **)&e->ack_data);
            oritlsf_free(&master_ctx->oritlsf_pool, (void **)&e);
            continue;
        }
        if (e->id_connection == id_connection &&
            sockaddr_equal((const struct sockaddr *)&e->remote_addr, (const struct sockaddr *)remote_addr)) {
            ssize_t sent = -1;
            if (is_ipv4_mapped_in6(&e->remote_addr)) {
                struct sockaddr_in remote_addr4;
                memset(&remote_addr4, 0, sizeof(remote_addr4));
                remote_addr4.sin_family = AF_INET;
                remote_addr4.sin_port = e->remote_addr.sin6_port;
                extract_ipv4_from_in6(&e->remote_addr, &remote_addr4.sin_addr);
                sent = sendto(master_ctx->ipv4_udp, e->ack_data, e->ack_len, 0,
                        (struct sockaddr *)&remote_addr4, sizeof(remote_addr4));
            } else {
                sent = sendto(master_ctx->ipv6_udp, e->ack_data, e->ack_len, 0,
                        (struct sockaddr *)&e->remote_addr, sizeof(e->remote_addr));
            }
            if (sent == (ssize_t)e->ack_len) {
                LOG_INFO("%sDISCONNECT retry dijawab dari ACK tersimpan.", label);
                return SUCCESS;
            }
            LOG_ERROR("%sGagal mengirim ulang ACK tersimpan.", label);
            return FAILURE;
        }
        pp = &e->next;
    }
    return FAILURE_NOTFOUND;
}

void master_disconnect_ack_cleanup(master_context_t *master_ctx) {
    master_disconnect_ack_entry_t *e = master_ctx->disconnect_ack_head;
    while (e) {
        master_disconnect_ack_entry_t *next = e->next;
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&e->ack_data);
        oritlsf_free(&master_ctx->oritlsf_pool, (void **)&e);
        e = next;
    }
    master_ctx->disconnect_ack_head = NULL;
}
