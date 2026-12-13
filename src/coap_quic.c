/*
 * coap_quic.c -- QUIC transport integration for libcoap
 *
 * Copyright (C) 2026
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include "coap3/coap_libcoap_build.h"
#include "coap3/coap_layers_internal.h"

#ifdef COAP_WITH_NGTCP2
#include <arpa/inet.h>
#include <errno.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_wolfssl.h>
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/openssl/ssl.h>
#endif

int
coap_quic_is_supported(void) {
#ifdef COAP_WITH_NGTCP2
  return 1;
#else
  return 0;
#endif
}

int
coap_quic_server_is_supported(void) {
#if defined(COAP_WITH_NGTCP2) && COAP_SERVER_SUPPORT
  return 1;
#else
  return 0;
#endif
}

#ifdef COAP_WITH_NGTCP2
typedef struct coap_quic_session_t {
  coap_session_t *session;
  ngtcp2_conn *conn;
  WOLFSSL_CTX *tls_ctx;
  WOLFSSL *tls;
  ngtcp2_crypto_conn_ref conn_ref;
  uint64_t expiry;            /* next ngtcp2 timer deadline */
  int64_t stream_id;
  uint8_t stream_available;
  uint8_t handshake_complete;
  uint8_t peer_stream_fin;
  uint8_t skip_connection_close;
  uint8_t is_server;
  uint8_t server_established;
  uint8_t *rx_data;
  size_t rx_len;
  size_t rx_offset;
  size_t rx_cap;
  uint8_t *tx_data;
  uint8_t *tx_acked;
  size_t tx_len;
  size_t tx_cap;
  size_t tx_acked_cap;
  uint64_t tx_base;
  uint64_t tx_submitted;
} coap_quic_session_t;

static int coap_quic_flush_stream(coap_session_t *session,
                                  coap_quic_session_t *quic);

/* The server learns the client's stream id from the first stream callback.
 * Stream 0 is the only client-initiated bidirectional stream allowed by the
 * initial profile, including when its first event is a reset or close. */
static int
coap_quic_track_stream(coap_quic_session_t *quic, int64_t stream_id) {
  if (stream_id == quic->stream_id)
    return 1;
  if (quic->is_server && stream_id == 0 && quic->stream_id < 0) {
    quic->stream_id = stream_id;
    return 1;
  }
  return 0;
}

static int
coap_quic_reserve(uint8_t **data, size_t *capacity, size_t needed,
                  size_t max_capacity) {
  uint8_t *new_data;
  size_t new_capacity;

  if (needed <= *capacity)
    return 1;
  if (needed > max_capacity)
    return 0;
  new_capacity = *capacity ? *capacity :
                 (max_capacity < 2048 ? max_capacity : 2048);
  while (new_capacity < needed) {
    if (new_capacity > max_capacity / 2) {
      new_capacity = max_capacity;
      break;
    }
    new_capacity *= 2;
  }
  new_data = (uint8_t *)coap_realloc_type(COAP_STRING, *data, new_capacity);
  if (!new_data)
    return 0;
  *data = new_data;
  *capacity = new_capacity;
  return 1;
}

/* A generated QUIC datagram that cannot be sent due to temporary socket
 * backpressure is treated as lost; ngtcp2's loss recovery will retransmit its
 * stream/control data. Permanent send errors still fail the session. */
static int
coap_quic_send_packet(coap_session_t *session, const uint8_t *packet,
                      size_t packet_len) {
  ssize_t sent;

  if (session->type == COAP_SESSION_TYPE_SERVER && session->endpoint)
    sent = coap_socket_send(&session->endpoint->sock, session, packet,
                            packet_len);
  else
    sent = coap_socket_write(&session->sock, packet, packet_len);
  if (sent == (ssize_t)packet_len)
    return 1;
  if ((sent == 0 &&
       !(session->type == COAP_SESSION_TYPE_SERVER && session->endpoint)) ||
      (sent < 0 &&
      (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))) {
    if (!(session->type == COAP_SESSION_TYPE_SERVER && session->endpoint)) {
      session->sock.flags &= ~COAP_SOCKET_WANT_WRITE;
#ifdef COAP_EPOLL_SUPPORT
      coap_epoll_ctl_mod(&session->sock, EPOLLIN, __func__);
#endif /* COAP_EPOLL_SUPPORT */
    }
    coap_log_debug("QUIC: UDP send deferred; loss recovery will retry\n");
    return 1;
  }
  coap_log_err("QUIC: failed to send UDP packet\n");
  return 0;
}

static int
coap_quic_recv_stream_data(ngtcp2_conn *conn, uint32_t flags,
                           int64_t stream_id, uint64_t offset,
                           const uint8_t *data, size_t datalen,
                           void *user_data, void *stream_user_data) {
  coap_quic_session_t *quic = (coap_quic_session_t *)user_data;
  size_t pending;
  (void)conn;
  (void)offset;
  (void)stream_user_data;

  if (!coap_quic_track_stream(quic, stream_id))
    return NGTCP2_ERR_CALLBACK_FAILURE;
  if (quic->rx_offset) {
    pending = quic->rx_len - quic->rx_offset;
    memmove(quic->rx_data, quic->rx_data + quic->rx_offset, pending);
    quic->rx_len = pending;
    quic->rx_offset = 0;
  }
  if (datalen > COAP_DEFAULT_MAX_PDU_RX_SIZE - quic->rx_len ||
      !coap_quic_reserve(&quic->rx_data, &quic->rx_cap,
                         quic->rx_len + datalen,
                         COAP_DEFAULT_MAX_PDU_RX_SIZE))
    return NGTCP2_ERR_CALLBACK_FAILURE;
  if (datalen) {
    memcpy(quic->rx_data + quic->rx_len, data, datalen);
    quic->rx_len += datalen;
  }
  if (flags & NGTCP2_STREAM_DATA_FLAG_FIN)
    quic->peer_stream_fin = 1;
  quic->session->sock.flags |= COAP_SOCKET_CAN_READ;
  return 0;
}

static int
coap_quic_stream_reset(ngtcp2_conn *conn, int64_t stream_id,
                       uint64_t final_size, uint64_t app_error_code,
                       void *user_data, void *stream_user_data) {
  coap_quic_session_t *quic = (coap_quic_session_t *)user_data;
  (void)conn;
  (void)final_size;
  (void)app_error_code;
  (void)stream_user_data;
  if (coap_quic_track_stream(quic, stream_id)) {
    quic->peer_stream_fin = 1;
    quic->session->sock.flags |= COAP_SOCKET_CAN_READ;
  }
  return 0;
}

static int
coap_quic_stream_close(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
                       uint64_t app_error_code, void *user_data,
                       void *stream_user_data) {
  coap_quic_session_t *quic = (coap_quic_session_t *)user_data;
  (void)conn;
  (void)flags;
  (void)app_error_code;
  (void)stream_user_data;
  if (coap_quic_track_stream(quic, stream_id)) {
    quic->peer_stream_fin = 1;
    quic->session->sock.flags |= COAP_SOCKET_CAN_READ;
  }
  return 0;
}

static int
coap_quic_acked_stream_data(ngtcp2_conn *conn, int64_t stream_id,
                            uint64_t offset, uint64_t datalen,
                            void *user_data, void *stream_user_data) {
  coap_quic_session_t *quic = (coap_quic_session_t *)user_data;
  uint64_t end = offset + datalen;
  uint64_t tx_end = quic->tx_base + quic->tx_len;
  size_t i;
  size_t trim = 0;
  (void)conn;
  (void)stream_user_data;

  if (stream_id != quic->stream_id || end < offset || offset < quic->tx_base ||
      end > tx_end)
    return NGTCP2_ERR_CALLBACK_FAILURE;
  for (i = (size_t)(offset - quic->tx_base);
       i < (size_t)(end - quic->tx_base); i++)
    quic->tx_acked[i] = 1;
  while (trim < quic->tx_len && quic->tx_acked[trim])
    trim++;
  if (trim) {
    memmove(quic->tx_data, quic->tx_data + trim, quic->tx_len - trim);
    memmove(quic->tx_acked, quic->tx_acked + trim, quic->tx_len - trim);
    quic->tx_len -= trim;
    quic->tx_base += trim;
  }
  quic->session->sock.flags |= COAP_SOCKET_CAN_WRITE;
  return 0;
}

static int
coap_quic_extend_local_streams_bidi(ngtcp2_conn *conn,
                                    uint64_t max_streams,
                                    void *user_data) {
  coap_quic_session_t *quic = (coap_quic_session_t *)user_data;
  (void)conn;
  (void)max_streams;
  quic->stream_available = 1;
  return 0;
}

static int
coap_quic_extend_stream_data(ngtcp2_conn *conn, int64_t stream_id,
                             uint64_t max_data, void *user_data,
                             void *stream_user_data) {
  coap_quic_session_t *quic = (coap_quic_session_t *)user_data;
  (void)conn;
  (void)max_data;
  (void)stream_user_data;
  if (stream_id == quic->stream_id)
    quic->session->sock.flags |= COAP_SOCKET_CAN_WRITE;
  return 0;
}

static int
coap_quic_extend_connection_data(ngtcp2_conn *conn, uint64_t max_data,
                                 void *user_data) {
  coap_quic_session_t *quic = (coap_quic_session_t *)user_data;
  (void)conn;
  (void)max_data;
  quic->session->sock.flags |= COAP_SOCKET_CAN_WRITE;
  return 0;
}

static int
coap_quic_handshake_completed(ngtcp2_conn *conn, void *user_data) {
  coap_quic_session_t *quic = (coap_quic_session_t *)user_data;
  (void)conn;
  quic->handshake_complete = 1;
  if (!quic->is_server)
    quic->stream_available = 1;
  return 0;
}

static int
coap_quic_open_stream(coap_session_t *session, coap_quic_session_t *quic) {
  int rv;

  if (!quic->handshake_complete || !quic->stream_available ||
      quic->stream_id >= 0)
    return 0;
  rv = ngtcp2_conn_open_bidi_stream(quic->conn, &quic->stream_id, NULL);
  if (rv == NGTCP2_ERR_STREAM_ID_BLOCKED) {
    quic->stream_available = 0;
    return 0;
  }
  if (rv != 0) {
    coap_log_err("QUIC: cannot open CoAP stream: %s\n", ngtcp2_strerror(rv));
    return -1;
  }
  quic->stream_available = 0;
  session->sock.lfunc[COAP_LAYER_SESSION].l_establish(session);
  return 1;
}

static ngtcp2_conn *
coap_quic_get_conn(ngtcp2_crypto_conn_ref *conn_ref) {
  coap_quic_session_t *quic = (coap_quic_session_t *)conn_ref->user_data;
  return quic->conn;
}

static void
coap_quic_rand(uint8_t *dest, size_t destlen,
               const ngtcp2_rand_ctx *rand_ctx) {
  (void)rand_ctx;
  while (destlen) {
    int chunk = destlen > 0x7fffffffU ? 0x7fffffff : (int)destlen;
    if (wolfSSL_RAND_bytes(dest, chunk) != WOLFSSL_SUCCESS) {
      memset(dest, 0, destlen);
      return;
    }
    dest += chunk;
    destlen -= (size_t)chunk;
  }
}

static int
coap_quic_new_cid(ngtcp2_conn *conn, ngtcp2_cid *cid,
                  ngtcp2_stateless_reset_token *token, size_t cidlen,
                  void *user_data) {
  (void)conn;
  (void)user_data;
  cid->datalen = cidlen;
  if (wolfSSL_RAND_bytes(cid->data, (int)cidlen) != WOLFSSL_SUCCESS ||
      wolfSSL_RAND_bytes(token->data, sizeof(token->data)) != WOLFSSL_SUCCESS)
    return NGTCP2_ERR_CALLBACK_FAILURE;
  return 0;
}

static ngtcp2_tstamp
coap_quic_timestamp(void) {
  coap_tick_t ticks;
  coap_ticks(&ticks);
  return (ngtcp2_tstamp)ticks * NGTCP2_SECONDS / COAP_TICKS_PER_SECOND;
}

static int
coap_quic_set_peer_name(coap_session_t *session, WOLFSSL *tls) {
  char peer_name[512];
  uint8_t addr_buf[sizeof(struct in6_addr)];
  int is_ip = 0;

  if (session->quic_hostname) {
    if (session->quic_hostname->length >= sizeof(peer_name))
      return 0;
    memcpy(peer_name, session->quic_hostname->s,
           session->quic_hostname->length);
    peer_name[session->quic_hostname->length] = '\0';
    is_ip = inet_pton(AF_INET, peer_name, addr_buf) == 1 ||
            inet_pton(AF_INET6, peer_name, addr_buf) == 1;
  } else {
    const coap_address_t *remote = &session->addr_info.remote;
    const void *addr;
    if (remote->addr.sa.sa_family == AF_INET) {
      addr = &remote->addr.sin.sin_addr;
    } else if (remote->addr.sa.sa_family == AF_INET6) {
      addr = &remote->addr.sin6.sin6_addr;
    } else {
      return 0;
    }
    if (!inet_ntop(remote->addr.sa.sa_family, addr, peer_name,
                   sizeof(peer_name)))
      return 0;
    is_ip = 1;
  }

  if (is_ip)
    return wolfSSL_check_ip_address(tls, peer_name) == WOLFSSL_SUCCESS;

  /* Send DNS SNI and require the certificate to identify the same name. */
  return wolfSSL_set_tlsext_host_name(tls, peer_name) == WOLFSSL_SUCCESS &&
         wolfSSL_check_domain_name(tls, peer_name) == WOLFSSL_SUCCESS;
}

static int
coap_quic_write_packet(coap_session_t *session, coap_quic_session_t *quic) {
  uint8_t packet[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
  ngtcp2_path path;
  ngtcp2_ssize packet_len;

  memset(&path, 0, sizeof(path));
  path.local.addr = (struct sockaddr *)&session->addr_info.local.addr;
  path.local.addrlen = session->addr_info.local.size;
  path.remote.addr = (struct sockaddr *)&session->addr_info.remote.addr;
  path.remote.addrlen = session->addr_info.remote.size;
  packet_len = ngtcp2_conn_write_pkt(quic->conn, &path, NULL, packet,
                                     sizeof(packet), coap_quic_timestamp());
  if (packet_len < 0) {
    coap_log_err("QUIC: packet generation failed: %s\n",
                 ngtcp2_strerror((int)packet_len));
    return 0;
  }
  if (packet_len == 0)
    return 1;
  return coap_quic_send_packet(session, packet, (size_t)packet_len);
}

/* Allocate the state shared by the ngtcp2 connection and libcoap session. */
int
coap_quic_session_init(coap_session_t *session) {
  coap_quic_session_t *quic;

  quic = (coap_quic_session_t *)coap_malloc_type(COAP_DTLS_SESSION,
                                                  sizeof(*quic));
  if (!quic)
    return 0;
  memset(quic, 0, sizeof(*quic));
  quic->stream_id = -1;
  session->quic = quic;
  quic->session = session;
  return 1;
}

int
coap_quic_start(coap_session_t *session) {
  coap_quic_session_t *quic = (coap_quic_session_t *)session->quic;
  ngtcp2_path path;
  ngtcp2_callbacks callbacks;
  ngtcp2_settings settings;
  ngtcp2_transport_params params;
  ngtcp2_cid dcid, scid;
  int rv;

  if (!quic || !(session->sock.flags & COAP_SOCKET_CONNECTED))
    return 0;
  session->state = COAP_SESSION_STATE_HANDSHAKE;

  quic->tls_ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
  if (!quic->tls_ctx ||
      ngtcp2_crypto_wolfssl_configure_client_context(quic->tls_ctx) != 0 ||
      wolfSSL_CTX_set_default_verify_paths(quic->tls_ctx) != WOLFSSL_SUCCESS) {
    coap_log_err("QUIC: failed to initialize wolfSSL client context\n");
    goto error;
  }
  wolfSSL_CTX_set_verify(quic->tls_ctx, WOLFSSL_VERIFY_PEER, NULL);
  quic->tls = wolfSSL_new(quic->tls_ctx);
  if (!quic->tls ||
      wolfSSL_set_alpn_protos(quic->tls, (const unsigned char *)"\x04coap", 5) !=
        0) {
    coap_log_err("QUIC: failed to initialize wolfSSL session\n");
    goto error;
  }
  if (!coap_quic_set_peer_name(session, quic->tls)) {
    coap_log_err("QUIC: unable to configure peer certificate name check\n");
    goto error;
  }

  memset(&callbacks, 0, sizeof(callbacks));
  callbacks.client_initial = ngtcp2_crypto_client_initial_cb;
  callbacks.handshake_completed = coap_quic_handshake_completed;
  callbacks.recv_stream_data = coap_quic_recv_stream_data;
  callbacks.stream_reset = coap_quic_stream_reset;
  callbacks.stream_close = coap_quic_stream_close;
  callbacks.acked_stream_data_offset = coap_quic_acked_stream_data;
  callbacks.extend_max_local_streams_bidi =
      coap_quic_extend_local_streams_bidi;
  callbacks.extend_max_stream_data = coap_quic_extend_stream_data;
  callbacks.extend_max_data = coap_quic_extend_connection_data;
  callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
  callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
  callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
  callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
  callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
  callbacks.rand = coap_quic_rand;
  callbacks.update_key = ngtcp2_crypto_update_key_cb;
  callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
  callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
  callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
  callbacks.get_new_connection_id2 = coap_quic_new_cid;
  callbacks.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;

  memset(&path, 0, sizeof(path));
  path.local.addr = (struct sockaddr *)&session->addr_info.local.addr;
  path.local.addrlen = session->addr_info.local.size;
  path.remote.addr = (struct sockaddr *)&session->addr_info.remote.addr;
  path.remote.addrlen = session->addr_info.remote.size;
  memset(&dcid, 0, sizeof(dcid));
  memset(&scid, 0, sizeof(scid));
  dcid.datalen = NGTCP2_MIN_INITIAL_DCIDLEN;
  scid.datalen = 8;
  coap_quic_rand(dcid.data, dcid.datalen, NULL);
  coap_quic_rand(scid.data, scid.datalen, NULL);

  ngtcp2_settings_default(&settings);
  settings.initial_ts = coap_quic_timestamp();
  ngtcp2_transport_params_default(&params);
  params.initial_max_data = COAP_DEFAULT_MAX_PDU_RX_SIZE;
  params.initial_max_stream_data_bidi_local = COAP_DEFAULT_MAX_PDU_RX_SIZE;
  params.initial_max_stream_data_bidi_remote = COAP_DEFAULT_MAX_PDU_RX_SIZE;
  params.initial_max_streams_bidi = 1;
  quic->conn_ref.get_conn = coap_quic_get_conn;
  quic->conn_ref.user_data = quic;

  rv = ngtcp2_conn_client_new(&quic->conn, &dcid, &scid, &path,
                              NGTCP2_PROTO_VER_V1, &callbacks, &settings,
                              &params, NULL, quic);
  if (rv != 0) {
    coap_log_err("QUIC: ngtcp2_conn_client_new: %s\n", ngtcp2_strerror(rv));
    goto error;
  }
  wolfSSL_set_app_data(quic->tls, &quic->conn_ref);
  ngtcp2_conn_set_tls_native_handle(quic->conn, quic->tls);

  /* Emit the first QUIC Initial packet. Subsequent packet processing and
   * timer-driven retransmission are handled by the event-loop integration. */
  if (!coap_quic_write_packet(session, quic))
    goto error;
  quic->expiry = ngtcp2_conn_get_expiry2(quic->conn);
  return 1;

error:
  coap_quic_close(session);
  return 0;
}

ssize_t
coap_quic_read(coap_session_t *session, uint8_t *data, size_t datalen) {
  coap_quic_session_t *quic = (coap_quic_session_t *)session->quic;
  uint8_t packet[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
  ngtcp2_path path;
  ngtcp2_pkt_info pi;
  ssize_t packet_len;
  int rv;

  if (!quic || !quic->conn)
    return -1;
  if (quic->peer_stream_fin && quic->rx_offset == quic->rx_len) {
    session->sock.flags &= ~COAP_SOCKET_CAN_READ;
    return -1;
  }
  if (!quic->is_server && quic->rx_offset == quic->rx_len) {
    packet_len = coap_socket_read(&session->sock, packet, sizeof(packet));
    if (packet_len <= 0)
      return packet_len;
    memset(&path, 0, sizeof(path));
    memset(&pi, 0, sizeof(pi));
    path.local.addr = (struct sockaddr *)&session->addr_info.local.addr;
    path.local.addrlen = session->addr_info.local.size;
    path.remote.addr = (struct sockaddr *)&session->addr_info.remote.addr;
    path.remote.addrlen = session->addr_info.remote.size;
    rv = ngtcp2_conn_read_pkt(quic->conn, &path, &pi, packet,
                              (size_t)packet_len, coap_quic_timestamp());
    if (rv != 0) {
      if (rv == NGTCP2_ERR_DRAINING)
        quic->skip_connection_close = 1;
      coap_log_debug("QUIC: packet processing failed: %s\n",
                     ngtcp2_strerror(rv));
      return -1;
    }
    if (coap_quic_open_stream(session, quic) < 0 ||
        !coap_quic_write_packet(session, quic) ||
        coap_quic_flush_stream(session, quic) < 0)
      return -1;
    quic->expiry = ngtcp2_conn_get_expiry2(quic->conn);
  }
  if (quic->rx_offset < quic->rx_len) {
    size_t available = quic->rx_len - quic->rx_offset;
    size_t copied = available < datalen ? available : datalen;

    memcpy(data, quic->rx_data + quic->rx_offset, copied);
    quic->rx_offset += copied;
    /* Return receive credit only after libcoap has drained bytes from the
     * bounded application buffer. This keeps QUIC flow control aligned with
     * the memory limit instead of permanently stopping at the initial
     * transport window. */
    if (copied) {
      rv = ngtcp2_conn_extend_max_stream_offset(quic->conn, quic->stream_id,
                                                copied);
      if (rv != 0) {
        coap_log_err("QUIC: failed to extend stream receive window: %s\n",
                     ngtcp2_strerror(rv));
        return -1;
      }
      ngtcp2_conn_extend_max_offset(quic->conn, copied);
      if (!coap_quic_write_packet(session, quic))
        return -1;
      quic->expiry = ngtcp2_conn_get_expiry2(quic->conn);
    }
    if (quic->rx_offset == quic->rx_len) {
      quic->rx_offset = 0;
      quic->rx_len = 0;
      if (!quic->peer_stream_fin)
        session->sock.flags &= ~COAP_SOCKET_CAN_READ;
    }
    return (ssize_t)copied;
  }
  if (quic->peer_stream_fin) {
    session->sock.flags &= ~COAP_SOCKET_CAN_READ;
    return -1;
  }
  session->sock.flags &= ~COAP_SOCKET_CAN_READ;
  return 0;
}

ssize_t
coap_quic_write(coap_session_t *session, const uint8_t *data, size_t datalen) {
  coap_quic_session_t *quic = (coap_quic_session_t *)session->quic;
  size_t available, accepted;

  if (!quic || !quic->conn || !datalen)
    return 0;
  available = COAP_DEFAULT_MAX_PDU_RX_SIZE - quic->tx_len;
  accepted = datalen < available ? datalen : available;
  if (!accepted)
    return 0;
  if (!coap_quic_reserve(&quic->tx_data, &quic->tx_cap,
                         quic->tx_len + accepted,
                         COAP_DEFAULT_MAX_PDU_RX_SIZE) ||
      !coap_quic_reserve(&quic->tx_acked, &quic->tx_acked_cap,
                         quic->tx_len + accepted,
                         COAP_DEFAULT_MAX_PDU_RX_SIZE))
    return -1;
  memcpy(quic->tx_data + quic->tx_len, data, accepted);
  memset(quic->tx_acked + quic->tx_len, 0, accepted);
  quic->tx_len += accepted;
  if (coap_quic_flush_stream(session, quic) < 0)
    return -1;
  return (ssize_t)accepted;
}

static int
coap_quic_flush_stream(coap_session_t *session, coap_quic_session_t *quic) {
  while (quic->stream_id >= 0 &&
         quic->tx_submitted < quic->tx_base + quic->tx_len) {
    uint8_t packet[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
    ngtcp2_path path;
    ngtcp2_pkt_info pi;
    ngtcp2_vec vec;
    ngtcp2_ssize data_written = -1;
    ngtcp2_ssize packet_len;
    size_t index = (size_t)(quic->tx_submitted - quic->tx_base);
    size_t data_len = quic->tx_len - index;

    memset(&path, 0, sizeof(path));
    memset(&pi, 0, sizeof(pi));
    path.local.addr = (struct sockaddr *)&session->addr_info.local.addr;
    path.local.addrlen = session->addr_info.local.size;
    path.remote.addr = (struct sockaddr *)&session->addr_info.remote.addr;
    path.remote.addrlen = session->addr_info.remote.size;
    vec.base = quic->tx_data + index;
    vec.len = data_len;
    packet_len = ngtcp2_conn_writev_stream(quic->conn, &path, &pi, packet,
                                            sizeof(packet), &data_written,
                                            NGTCP2_WRITE_STREAM_FLAG_NONE,
                                            quic->stream_id, &vec, 1,
                                            coap_quic_timestamp());
    if (packet_len == NGTCP2_ERR_STREAM_DATA_BLOCKED)
      break;
    if (packet_len < 0) {
      coap_log_err("QUIC: stream packet generation failed: %s\n",
                   ngtcp2_strerror((int)packet_len));
      return -1;
    }
    if (data_written > 0) {
      if ((size_t)data_written > data_len)
        return -1;
      quic->tx_submitted += (uint64_t)data_written;
    }
    if (packet_len > 0) {
      if (!coap_quic_send_packet(session, packet, (size_t)packet_len))
        return -1;
    }
    quic->expiry = ngtcp2_conn_get_expiry2(quic->conn);
    if (data_written <= 0)
      break;
  }
  return 0;
}

static int
coap_quic_server_alpn_select(WOLFSSL *tls COAP_UNUSED,
                             const unsigned char **out,
                             unsigned char *outlen,
                             const unsigned char *in,
                             unsigned int inlen,
                             void *arg COAP_UNUSED) {
  static const unsigned char coap_alpn[] = {4, 'c', 'o', 'a', 'p'};
  unsigned char *selected = NULL;
  int rv = wolfSSL_select_next_proto(&selected, outlen, coap_alpn,
                                     sizeof(coap_alpn), in, inlen);
  if (rv != OPENSSL_NPN_NEGOTIATED)
    return SSL_TLSEXT_ERR_ALERT_FATAL;
  *out = selected;
  return SSL_TLSEXT_ERR_OK;
}

int
coap_quic_handle_packet(coap_session_t *session, const uint8_t *data,
                        size_t data_len, coap_tick_t now) {
#if COAP_SERVER_SUPPORT
  coap_quic_session_t *quic = (coap_quic_session_t *)session->quic;
  ngtcp2_path path;
  ngtcp2_pkt_info pi;
  ngtcp2_pkt_hd hd;
  int rv;
  int emit_new_session = 0;

  if (!quic || session->type != COAP_SESSION_TYPE_SERVER || !session->endpoint)
    return -1;
  memset(&path, 0, sizeof(path));
  path.local.addr = (struct sockaddr *)&session->addr_info.local.addr;
  path.local.addrlen = session->addr_info.local.size;
  path.remote.addr = (struct sockaddr *)&session->addr_info.remote.addr;
  path.remote.addrlen = session->addr_info.remote.size;
  memset(&pi, 0, sizeof(pi));

  if (!quic->conn) {
    ngtcp2_callbacks callbacks;
    ngtcp2_settings settings;
    ngtcp2_transport_params params;
    ngtcp2_cid scid;

    if (ngtcp2_accept(&hd, data, data_len) != 0 ||
        hd.type != NGTCP2_PKT_INITIAL)
      return -1;
    quic->is_server = 1;
    quic->tls_ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (!quic->tls_ctx ||
        ngtcp2_crypto_wolfssl_configure_server_context(quic->tls_ctx) != 0) {
      coap_log_err("QUIC: failed to initialize wolfSSL server context\n");
      return -1;
    }
    wolfSSL_CTX_set_alpn_select_cb(quic->tls_ctx,
                                   coap_quic_server_alpn_select, NULL);
    quic->tls = wolfSSL_new(quic->tls_ctx);
    if (!quic->tls ||
        !coap_dtls_context_setup_quic_server(session->context, session,
                                             quic->tls)) {
      coap_log_err("QUIC: failed to configure server certificate/key\n");
      return -1;
    }
    memset(&callbacks, 0, sizeof(callbacks));
    callbacks.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
    callbacks.handshake_completed = coap_quic_handshake_completed;
    callbacks.recv_stream_data = coap_quic_recv_stream_data;
    callbacks.stream_reset = coap_quic_stream_reset;
    callbacks.stream_close = coap_quic_stream_close;
    callbacks.acked_stream_data_offset = coap_quic_acked_stream_data;
    callbacks.extend_max_local_streams_bidi =
        coap_quic_extend_local_streams_bidi;
    callbacks.extend_max_stream_data = coap_quic_extend_stream_data;
    callbacks.extend_max_data = coap_quic_extend_connection_data;
    callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
    callbacks.rand = coap_quic_rand;
    callbacks.update_key = ngtcp2_crypto_update_key_cb;
    callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    callbacks.get_new_connection_id2 = coap_quic_new_cid;
    callbacks.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = coap_quic_timestamp();
    ngtcp2_transport_params_default(&params);
    params.initial_max_data = COAP_DEFAULT_MAX_PDU_RX_SIZE;
    params.initial_max_stream_data_bidi_local =
        COAP_DEFAULT_MAX_PDU_RX_SIZE;
    params.initial_max_stream_data_bidi_remote =
        COAP_DEFAULT_MAX_PDU_RX_SIZE;
    params.initial_max_streams_bidi = 1;
    memset(&scid, 0, sizeof(scid));
    scid.datalen = 8;
    coap_quic_rand(scid.data, scid.datalen, NULL);
    quic->conn_ref.get_conn = coap_quic_get_conn;
    quic->conn_ref.user_data = quic;
    rv = ngtcp2_conn_server_new(&quic->conn, &hd.scid, &scid, &path,
                                hd.version, &callbacks, &settings, &params,
                                NULL, quic);
    if (rv != 0) {
      coap_log_err("QUIC: ngtcp2_conn_server_new: %s\n", ngtcp2_strerror(rv));
      return -1;
    }
    wolfSSL_set_app_data(quic->tls, &quic->conn_ref);
    ngtcp2_conn_set_tls_native_handle(quic->conn, quic->tls);
  }
  rv = ngtcp2_conn_read_pkt(quic->conn, &path, &pi, data, data_len,
                            coap_quic_timestamp());
  if (rv != 0) {
    if (rv == NGTCP2_ERR_DRAINING)
      quic->skip_connection_close = 1;
    coap_log_debug("QUIC: server packet rejected: %s\n", ngtcp2_strerror(rv));
    return -1;
  }
  if (!coap_quic_write_packet(session, quic))
    return -1;
  if (quic->is_server && quic->handshake_complete &&
      !quic->server_established) {
    quic->server_established = 1;
    session->state = COAP_SESSION_STATE_ESTABLISHED;
    session->sock.lfunc[COAP_LAYER_SESSION].l_establish(session);
    emit_new_session = 1;
  }
  if (coap_quic_flush_stream(session, quic) < 0)
    return -1;
  quic->expiry = ngtcp2_conn_get_expiry2(quic->conn);
  session->last_rx_tx = now;
  if (quic->rx_len)
    session->sock.flags |= COAP_SOCKET_CAN_READ;
  if (emit_new_session)
    coap_handle_event_lkd(session->context, COAP_EVENT_SERVER_SESSION_NEW,
                          session);
  return 1;
#else
  (void)session;
  (void)data;
  (void)data_len;
  (void)now;
  return -1;
#endif
}

coap_tick_t
coap_quic_get_timeout(coap_session_t *session) {
  coap_quic_session_t *quic = (coap_quic_session_t *)session->quic;

  if (!quic || quic->expiry == UINT64_MAX)
    return 0;
  return (coap_tick_t)(quic->expiry / NGTCP2_SECONDS * COAP_TICKS_PER_SECOND +
                       quic->expiry % NGTCP2_SECONDS * COAP_TICKS_PER_SECOND /
                       NGTCP2_SECONDS);
}

int
coap_quic_handle_timeout(coap_session_t *session, coap_tick_t now) {
  coap_quic_session_t *quic = (coap_quic_session_t *)session->quic;
  int rv;

  if (!quic || !quic->conn || quic->expiry == UINT64_MAX ||
      coap_quic_get_timeout(session) > now)
    return 0;
  rv = ngtcp2_conn_handle_expiry(quic->conn, coap_quic_timestamp());
  if (rv != 0) {
    if (rv == NGTCP2_ERR_IDLE_CLOSE) {
      quic->skip_connection_close = 1;
      coap_log_debug("QUIC: connection closed after idle timeout\n");
    } else {
      coap_log_err("QUIC: timeout handling failed: %s\n", ngtcp2_strerror(rv));
    }
    return -1;
  }
  if (!coap_quic_write_packet(session, quic))
    return -1;
  if (coap_quic_flush_stream(session, quic) < 0)
    return -1;
  quic->expiry = ngtcp2_conn_get_expiry2(quic->conn);
  return 0;
}

void
coap_quic_establish(coap_session_t *session) {
  coap_session_establish(session);
}

void
coap_quic_close(coap_session_t *session) {
  if (session->quic) {
    coap_quic_session_t *quic = (coap_quic_session_t *)session->quic;
    if (quic->conn && !quic->skip_connection_close &&
        (coap_netif_available(session) ||
         (session->type == COAP_SESSION_TYPE_SERVER && session->endpoint &&
          session->endpoint->sock.flags != COAP_SOCKET_EMPTY))) {
      uint8_t packet[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
      ngtcp2_path path;
      ngtcp2_pkt_info pi;
      ngtcp2_ccerr ccerr;
      ngtcp2_ssize packet_len;

      memset(&path, 0, sizeof(path));
      memset(&pi, 0, sizeof(pi));
      path.local.addr = (struct sockaddr *)&session->addr_info.local.addr;
      path.local.addrlen = session->addr_info.local.size;
      path.remote.addr = (struct sockaddr *)&session->addr_info.remote.addr;
      path.remote.addrlen = session->addr_info.remote.size;
      ngtcp2_ccerr_default(&ccerr);
      ngtcp2_ccerr_set_application_error(&ccerr, 0, NULL, 0);
      packet_len = ngtcp2_conn_write_connection_close(
          quic->conn, &path, &pi, packet, sizeof(packet), &ccerr,
          coap_quic_timestamp());
      if (packet_len > 0) {
        if (session->type == COAP_SESSION_TYPE_SERVER && session->endpoint)
          (void)coap_socket_send(&session->endpoint->sock, session, packet,
                                 (size_t)packet_len);
        else
          (void)coap_socket_write(&session->sock, packet,
                                  (size_t)packet_len);
      }
    }
    if (quic->conn)
      ngtcp2_conn_del(quic->conn);
    if (quic->tls)
      wolfSSL_free(quic->tls);
    if (quic->tls_ctx)
      wolfSSL_CTX_free(quic->tls_ctx);
    coap_free_type(COAP_STRING, quic->rx_data);
    coap_free_type(COAP_STRING, quic->tx_data);
    coap_free_type(COAP_STRING, quic->tx_acked);
    coap_free_type(COAP_DTLS_SESSION, quic);
    session->quic = NULL;
  }
}
#else
int
coap_quic_handle_packet(coap_session_t *session, const uint8_t *data,
                        size_t data_len, coap_tick_t now) {
  (void)session;
  (void)data;
  (void)data_len;
  (void)now;
  return -1;
}

int
coap_quic_session_init(coap_session_t *session) {
  (void)session;
  return 0;
}

int
coap_quic_start(coap_session_t *session) {
  (void)session;
  return 0;
}

coap_tick_t
coap_quic_get_timeout(coap_session_t *session) {
  (void)session;
  return 0;
}

int
coap_quic_handle_timeout(coap_session_t *session, coap_tick_t now) {
  (void)session;
  (void)now;
  return 0;
}
#endif /* COAP_WITH_NGTCP2 */
