/** @file
 *
 * TLS Session Checkpoint (pcap-sip-tls-checkpoint/v1 / TLSC DSB) support
 * for mid-stream TLS decryption of rotated capture slices.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef __PACKET_TLS_CHECKPOINT_H__
#define __PACKET_TLS_CHECKPOINT_H__

#include <epan/packet.h>
#include <epan/address.h>
#include <epan/conversation.h>
#include "packet-tls-utils.h"

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * Reset file-scoped checkpoint state. Called from TLS init/cleanup.
 */
void tls_checkpoint_reset(void);

/**
 * Load a pcap-sip-tls-checkpoint/v1 JSON document from disk (sidecar).
 * Secrets are merged into @p mk_map; sessions are indexed by 5-tuple.
 *
 * @return true if at least one session was indexed.
 */
bool tls_checkpoint_load_file(const char *filename, ssl_master_key_map_t *mk_map);

/**
 * Parse a TLSC DSB payload (UTF-8 JSON) and merge into the index / key map.
 */
void tls_checkpoint_process_block(const void *data, unsigned size,
                                  ssl_master_key_map_t *mk_map);

/**
 * If @p ssl has no keys yet and a checkpoint session matches the packet
 * endpoints, bootstrap TLS 1.3 (or 1.2) decrypt state including record seq.
 * When encapsulation / app_protocol are present, also set the TLS app
 * dissector (WebSocket or SIP) on @p ssl and seed WebSocket conversation
 * state on @p conv.
 *
 * @return true if a TLS crypto checkpoint was applied.
 */
bool tls_checkpoint_try_apply(SslDecryptSession *ssl,
                              conversation_t *conv,
                              const address *addr_a, uint32_t port_a,
                              const address *addr_b, uint32_t port_b,
                              ssl_master_key_map_t *mk_map);

/**
 * Look up optional app-layer handoff fields for a matching 5-tuple.
 * Any of the out pointers may be NULL. Returned string pointers are
 * file-scoped (or NULL when the key was absent).
 *
 * @return true if a checkpoint session matched the endpoints.
 */
bool tls_checkpoint_lookup_app_layer(const address *addr_a, uint32_t port_a,
                                     const address *addr_b, uint32_t port_b,
                                     const char **encapsulation,
                                     const char **app_protocol,
                                     const char **websocket_extensions);

/**
 * Apply optional app-layer handoff (WebSocket / SIP) to a TLS session.
 * Used by TLSC checkpoint bootstrap and by TLSA EPB reload.
 * Missing/NULL keys mean TLS decrypt only.
 */
void tls_apply_app_layer_handoff(SslDecryptSession *ssl,
                                 conversation_t *conv,
                                 uint16_t server_port,
                                 const char *encapsulation,
                                 const char *app_protocol,
                                 const char *websocket_extensions);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* __PACKET_TLS_CHECKPOINT_H__ */
