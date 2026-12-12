#ifndef WORKERS_HEARTBEAT_SEND_H
#define WORKERS_HEARTBEAT_SEND_H

#include "orilink.h"
#include "orilink/heartbeat.h"
#include "types.h"
#include "workers/master_ipc_cmds.h"
#include "workers/worker_ipc.h"
#include "workers/workers.h"

static inline status_t send_heartbeat(worker_context_t *worker_ctx, void *xsession, orilink_protocol_type_t orilink_protocol) {
    worker_type_t wot = *worker_ctx->wot;
    switch (wot) {
        case COW: {
                      cow_c_session_t *session = (cow_c_session_t *)xsession;
                      orilink_identity_t *identity = session->identity;
                      orilink_security_t *security = session->security;
                      //======================================================================
                      double hb_interval = node_hb_interval_with_jitter_us(session->rtt->value_prediction, session->retry->value_prediction);
                      session->heartbeat.last_send_heartbeat_interval = hb_interval;
                      //======================================================================
                      uint64_t_status_t current_time = get_monotonic_time_ns(worker_ctx->label);
                      if (current_time.status != SUCCESS) {
                          return FAILURE;
                      }
                      //----------------------------------------------------------------------
                      session->heartbeat.heartbeat.sent_try_count++;
                      session->heartbeat.heartbeat.sent_time = current_time.r_uint64_t;
                      uint8_t l_inc_ctr = 0x01;
                      orilink_protocol_t_status_t orilink_cmd_result = orilink_prepare_cmd_heartbeat(
                              worker_ctx->label,
                              &worker_ctx->oritlsf_pool,
                              l_inc_ctr,
                              identity->remote_wot,
                              identity->remote_index,
                              identity->remote_session_index,
                              identity->local_wot,
                              identity->local_index,
                              identity->local_session_index,
                              identity->id_connection,
                              identity->local_id,
                              identity->remote_id,
                              hb_interval,
                              session->heartbeat.heartbeat.sent_try_count
                              );
                      if (orilink_cmd_result.status != SUCCESS) {
                          if (l_inc_ctr != 0xFF) {
                              decrement_ctr(&security->local_ctr, security->local_nonce);
                          }
                          return FAILURE;
                      }
                      session->heartbeat.heartbeat.udp_data = create_orilink_raw_protocol_packet(
                              worker_ctx->label,
                              &worker_ctx->oritlsf_pool,
                              security->aes_key,
                              security->mac_key,
                              security->local_nonce,
                              &security->local_ctr,
                              orilink_cmd_result.r_orilink_protocol_t
                              );
                      CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &orilink_cmd_result.r_orilink_protocol_t);
                      if (session->heartbeat.heartbeat.udp_data->status != SUCCESS) {
                          if (l_inc_ctr != 0xFF) {
                              decrement_ctr(&security->local_ctr, security->local_nonce);
                          }
                          return FAILURE;
                      }
                      //print_hex("COW Sending Heartbeat ", udp_data->data, udp_data->len, 1);
                      if (worker_master_udp_data_send_ipc(
                                  worker_ctx->label,
                                  worker_ctx,
                                  identity->local_wot,
                                  identity->local_index,
                                  identity->local_session_index,
                                  (uint8_t)orilink_protocol,
                                  session->heartbeat.heartbeat.sent_try_count,
                                  &session->identity->remote_addr,
                                  &session->heartbeat.heartbeat
                                  ) != SUCCESS
                         )
                      {
                          if (l_inc_ctr != 0xFF) {
                              decrement_ctr(&security->local_ctr, security->local_nonce);
                          }
                          return FAILURE;
                      }
                      session->heartbeat.heartbeat.sent = true;
                      session->heartbeat.heartbeat.ack_rcvd = false;
                      session->heartbeat.heartbeat_ack.rcvd = false;
                      break;
                  }
        case SIO: {
                      sio_c_session_t *session = (sio_c_session_t *)xsession;
                      orilink_identity_t *identity = session->identity;
                      orilink_security_t *security = session->security;
                      //======================================================================
                      double hb_interval = node_hb_interval_with_jitter_us(session->rtt->value_prediction, session->retry->value_prediction);
                      session->heartbeat.last_send_heartbeat_interval = hb_interval;
                      //======================================================================
                      uint64_t_status_t current_time = get_monotonic_time_ns(worker_ctx->label);
                      if (current_time.status != SUCCESS) {
                          return FAILURE;
                      }
                      //----------------------------------------------------------------------
                      session->heartbeat.heartbeat.sent_try_count++;
                      session->heartbeat.heartbeat.sent_time = current_time.r_uint64_t;
                      uint8_t l_inc_ctr = 0x01;
                      orilink_protocol_t_status_t orilink_cmd_result = orilink_prepare_cmd_heartbeat(
                              worker_ctx->label,
                              &worker_ctx->oritlsf_pool,
                              l_inc_ctr,
                              identity->remote_wot,
                              identity->remote_index,
                              identity->remote_session_index,
                              identity->local_wot,
                              identity->local_index,
                              identity->local_session_index,
                              identity->id_connection,
                              identity->local_id,
                              identity->remote_id,
                              hb_interval,
                              session->heartbeat.heartbeat.sent_try_count
                              );
                      if (orilink_cmd_result.status != SUCCESS) {
                          if (l_inc_ctr != 0xFF) {
                              decrement_ctr(&security->local_ctr, security->local_nonce);
                          }
                          return FAILURE;
                      }
                      session->heartbeat.heartbeat.udp_data = create_orilink_raw_protocol_packet(
                              worker_ctx->label,
                              &worker_ctx->oritlsf_pool,
                              security->aes_key,
                              security->mac_key,
                              security->local_nonce,
                              &security->local_ctr,
                              orilink_cmd_result.r_orilink_protocol_t
                              );
                      CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &orilink_cmd_result.r_orilink_protocol_t);
                      if (session->heartbeat.heartbeat.udp_data->status != SUCCESS) {
                          if (l_inc_ctr != 0xFF) {
                              decrement_ctr(&security->local_ctr, security->local_nonce);
                          }
                          return FAILURE;
                      }
                      //print_hex("SIO Sending Heartbeat ", udp_data->data, udp_data->len, 1);
                      if (worker_master_udp_data_send_ipc(
                                  worker_ctx->label,
                                  worker_ctx,
                                  identity->local_wot,
                                  identity->local_index,
                                  identity->local_session_index,
                                  (uint8_t)orilink_protocol,
                                  session->heartbeat.heartbeat.sent_try_count,
                                  &session->identity->remote_addr,
                                  &session->heartbeat.heartbeat
                                  ) != SUCCESS
                         )
                      {
                          if (l_inc_ctr != 0xFF) {
                              decrement_ctr(&security->local_ctr, security->local_nonce);
                          }
                          return FAILURE;
                      }
                      session->heartbeat.heartbeat.sent = true;
                      session->heartbeat.heartbeat.ack_rcvd = false;
                      session->heartbeat.heartbeat_ack.rcvd = false;
                      break;
                  }
        default:
                  return FAILURE;
    }
    return SUCCESS;
}

static inline status_t send_heartbeat_ack(worker_context_t *worker_ctx, void *xsession, orilink_protocol_type_t orilink_protocol) {
    worker_type_t wot = *worker_ctx->wot;
    switch (wot) {
        case COW: {
                      cow_c_session_t *session = (cow_c_session_t *)xsession;
                      orilink_identity_t *identity = session->identity;
                      orilink_security_t *security = session->security;
                      //======================================================================
                      uint64_t_status_t current_time = get_monotonic_time_ns(worker_ctx->label);
                      if (current_time.status != SUCCESS) {
                          return FAILURE;
                      }
                      session->heartbeat.heartbeat_ack.ack_sent_try_count++;
                      session->heartbeat.heartbeat_ack.ack_sent_time = current_time.r_uint64_t;
                      //----------------------------------------------------------------------
                      uint8_t l_inc_ctr = 0x01;
                      orilink_protocol_t_status_t orilink_cmd_result = orilink_prepare_cmd_heartbeat_ack(
                              worker_ctx->label,
                              &worker_ctx->oritlsf_pool,
                              l_inc_ctr,
                              identity->remote_wot,
                              identity->remote_index,
                              identity->remote_session_index,
                              identity->local_wot,
                              identity->local_index,
                              identity->local_session_index,
                              identity->id_connection,
                              identity->local_id,
                              identity->remote_id,
                              session->heartbeat.heartbeat_ack.ack_sent_try_count
                              );
                      if (orilink_cmd_result.status != SUCCESS) {
                          return FAILURE;
                      }
                      session->heartbeat.heartbeat_ack.udp_data = create_orilink_raw_protocol_packet(
                              worker_ctx->label,
                              &worker_ctx->oritlsf_pool,
                              security->aes_key,
                              security->mac_key,
                              security->local_nonce,
                              &security->local_ctr,
                              orilink_cmd_result.r_orilink_protocol_t
                              );
                      CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &orilink_cmd_result.r_orilink_protocol_t);
                      if (session->heartbeat.heartbeat_ack.udp_data->status != SUCCESS) {
                          if (l_inc_ctr != 0xFF) {
                              decrement_ctr(&security->local_ctr, security->local_nonce);
                          }
                          return FAILURE;
                      }
                      if (worker_master_udp_data_ack_send_ipc(
                                  worker_ctx->label,
                                  worker_ctx,
                                  identity->local_wot,
                                  identity->local_index,
                                  identity->local_session_index,
                                  (uint8_t)ORILINK_HEARTBEAT_ACK,
                                  session->heartbeat.heartbeat_ack.ack_sent_try_count,
                                  &identity->remote_addr,
                                  &session->heartbeat.heartbeat_ack
                                  ) != SUCCESS
                         )
                      {
                          if (l_inc_ctr != 0xFF) {
                              decrement_ctr(&security->local_ctr, security->local_nonce);
                          }
                          return FAILURE;
                      }
                      if (session->heartbeat.heartbeat_ack.ack_sent_try_count > (uint8_t)0) {
                          double try_count = (double)session->heartbeat.heartbeat_ack.ack_sent_try_count-(double)1;
                          calculate_retry(worker_ctx, session, identity->local_wot, try_count);
                      }
                      session->heartbeat.heartbeat.sent = false;
                      session->heartbeat.heartbeat_ack.ack_sent = false;
                      break;
                  }
        case SIO: {
                      sio_c_session_t *session = (sio_c_session_t *)xsession;
                      orilink_identity_t *identity = session->identity;
                      orilink_security_t *security = session->security;
                      //======================================================================
                      uint64_t_status_t current_time = get_monotonic_time_ns(worker_ctx->label);
                      if (current_time.status != SUCCESS) {
                          return FAILURE;
                      }
                      session->heartbeat.heartbeat_ack.ack_sent_try_count++;
                      session->heartbeat.heartbeat_ack.ack_sent_time = current_time.r_uint64_t;
                      //----------------------------------------------------------------------
                      uint8_t l_inc_ctr = 0x01;
                      orilink_protocol_t_status_t orilink_cmd_result = orilink_prepare_cmd_heartbeat_ack(
                              worker_ctx->label,
                              &worker_ctx->oritlsf_pool,
                              l_inc_ctr,
                              identity->remote_wot,
                              identity->remote_index,
                              identity->remote_session_index,
                              identity->local_wot,
                              identity->local_index,
                              identity->local_session_index,
                              identity->id_connection,
                              identity->local_id,
                              identity->remote_id,
                              session->heartbeat.heartbeat_ack.ack_sent_try_count
                              );
                      if (orilink_cmd_result.status != SUCCESS) {
                          return FAILURE;
                      }
                      session->heartbeat.heartbeat_ack.udp_data = create_orilink_raw_protocol_packet(
                              worker_ctx->label,
                              &worker_ctx->oritlsf_pool,
                              security->aes_key,
                              security->mac_key,
                              security->local_nonce,
                              &security->local_ctr,
                              orilink_cmd_result.r_orilink_protocol_t
                              );
                      CLOSE_ORILINK_PROTOCOL(&worker_ctx->oritlsf_pool, &orilink_cmd_result.r_orilink_protocol_t);
                      if (session->heartbeat.heartbeat_ack.udp_data->status != SUCCESS) {
                          if (l_inc_ctr != 0xFF) {
                              decrement_ctr(&security->local_ctr, security->local_nonce);
                          }
                          return FAILURE;
                      }
                      if (worker_master_udp_data_ack_send_ipc(
                                  worker_ctx->label,
                                  worker_ctx,
                                  identity->local_wot,
                                  identity->local_index,
                                  identity->local_session_index,
                                  (uint8_t)ORILINK_HEARTBEAT_ACK,
                                  session->heartbeat.heartbeat_ack.ack_sent_try_count,
                                  &identity->remote_addr,
                                  &session->heartbeat.heartbeat_ack
                                  ) != SUCCESS
                         )
                      {
                          if (l_inc_ctr != 0xFF) {
                              decrement_ctr(&security->local_ctr, security->local_nonce);
                          }
                          return FAILURE;
                      }
                      if (session->heartbeat.heartbeat_cnt != 0x00) {
                          if (session->heartbeat.heartbeat_ack.ack_sent_try_count > (uint8_t)0) {
                              double try_count = (double)session->heartbeat.heartbeat_ack.ack_sent_try_count-(double)1;
                              calculate_retry(worker_ctx, session, identity->local_wot, try_count);
                          }
                          session->heartbeat.heartbeat.sent = false;
                          if (session->heartbeat.heartbeat_cnt == 0x01) {
                              session->heartbeat.heartbeat_cnt += 0x01;
                          }
                          session->heartbeat.heartbeat_ack.ack_sent = false;
                      }
                      break;
                  }
        default:
                  return FAILURE;
    }
    return SUCCESS;
}

#endif
