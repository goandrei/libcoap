/*
 * coap_quic.c -- QUIC transport integration skeleton for libcoap
 *
 * Copyright (C) 2026
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include "coap3/coap_libcoap_build.h"
#include "coap3/coap_layers_internal.h"

/*
 * QUIC data path implementation is added in the following milestones.
 * Keep protocol parsing and session creation gated until that data path is
 * available, even when the dependencies were found at configure time.
 */
int
coap_quic_is_supported(void) {
  /* M1 adds build integration only; the transport becomes usable in M2. */
  return 0;
}

#ifdef COAP_WITH_NGTCP2
/* M1 placeholders. Session creation remains gated by the support check above,
 * so these are not called until the QUIC data path is implemented. */
ssize_t
coap_quic_read(coap_session_t *session, uint8_t *data, size_t datalen) {
  (void)session;
  (void)data;
  (void)datalen;
  return 0;
}

ssize_t
coap_quic_write(coap_session_t *session, const uint8_t *data, size_t datalen) {
  (void)session;
  (void)data;
  (void)datalen;
  return 0;
}

void
coap_quic_establish(coap_session_t *session) {
  (void)session;
}

void
coap_quic_close(coap_session_t *session) {
  (void)session;
}
#endif /* COAP_WITH_NGTCP2 */
