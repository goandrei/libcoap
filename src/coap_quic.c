/*
 * coap_quic.c -- QUIC transport integration skeleton for libcoap
 *
 * Copyright (C) 2026
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include "coap3/coap_libcoap_build.h"
#include "coap3/coap_layers_internal.h"

#ifdef COAP_WITH_NGTCP2
#include <arpa/inet.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_wolfssl.h>
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#endif

/*
 * QUIC data path implementation is added in the following milestones.
 * Keep protocol parsing and session creation gated until that data path is
 * available, even when the dependencies were found at configure time.
 */
int
coap_quic_is_supported(void) {
#ifdef COAP_WITH_NGTCP2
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
  uint8_t handshake_complete;
} coap_quic_session_t;

static int
coap_quic_handshake_completed(ngtcp2_conn *conn, void *user_data) {
  coap_quic_session_t *quic = (coap_quic_session_t *)user_data;
  (void)conn;
  quic->handshake_complete = 1;
  /* M1 reports transport establishment. M2 starts the CoAP reliable
   * connection by sending CSM once the QUIC stream writer is available. */
  quic->session->state = COAP_SESSION_STATE_CSM;
  coap_session_connected(quic->session);
  return 0;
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
  ssize_t sent;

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
  sent = coap_socket_write(&session->sock, packet, (size_t)packet_len);
  return sent == packet_len;
}

/* M1 transport setup. Public session creation stays gated until the CoAP
 * stream write path is available. */
int
coap_quic_session_init(coap_session_t *session) {
  coap_quic_session_t *quic;

  quic = (coap_quic_session_t *)coap_malloc_type(COAP_DTLS_SESSION,
                                                  sizeof(*quic));
  if (!quic)
    return 0;
  memset(quic, 0, sizeof(*quic));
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
  (void)data;
  (void)datalen;
  coap_quic_session_t *quic = (coap_quic_session_t *)session->quic;
  uint8_t packet[NGTCP2_MAX_UDP_PAYLOAD_SIZE];
  ngtcp2_path path;
  ngtcp2_pkt_info pi;
  ssize_t packet_len;
  int rv;

  if (!quic || !quic->conn)
    return -1;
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
    coap_log_err("QUIC: packet processing failed: %s\n", ngtcp2_strerror(rv));
    return -1;
  }
  if (!coap_quic_write_packet(session, quic))
    return -1;
  quic->expiry = ngtcp2_conn_get_expiry2(quic->conn);
  return 0;
}

ssize_t
coap_quic_write(coap_session_t *session, const uint8_t *data, size_t datalen) {
  (void)session;
  (void)data;
  (void)datalen;
  return 0;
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
    coap_log_err("QUIC: timeout handling failed: %s\n", ngtcp2_strerror(rv));
    return -1;
  }
  if (!coap_quic_write_packet(session, quic))
    return -1;
  quic->expiry = ngtcp2_conn_get_expiry2(quic->conn);
  return 0;
}

void
coap_quic_establish(coap_session_t *session) {
  (void)session;
}

void
coap_quic_close(coap_session_t *session) {
  if (session->quic) {
    coap_quic_session_t *quic = (coap_quic_session_t *)session->quic;
    if (quic->conn && coap_netif_available(session)) {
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
      if (packet_len > 0)
        (void)coap_socket_write(&session->sock, packet, (size_t)packet_len);
    }
    if (quic->conn)
      ngtcp2_conn_del(quic->conn);
    if (quic->tls)
      wolfSSL_free(quic->tls);
    if (quic->tls_ctx)
      wolfSSL_CTX_free(quic->tls_ctx);
    coap_free_type(COAP_DTLS_SESSION, quic);
    session->quic = NULL;
  }
}
#else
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
